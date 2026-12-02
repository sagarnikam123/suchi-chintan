#!/usr/bin/env python3
"""
Kubernetes Cluster Audit Scanner (Radar-inspired posture checks)

Audits kubeconfig contexts locally — no Radar API. Evaluates workload
pod templates (Deployment, StatefulSet, DaemonSet, Job, CronJob) plus
cross-resource checks against Radar-inspired pkg/audit check IDs.

Requires: pip install kubernetes pyyaml

Usage:
    python get_eks_cluster_audit.py
    python get_eks_cluster_audit.py --context orbstack
    python get_eks_cluster_audit.py --namespace default
    python get_eks_cluster_audit.py --checks privileged,livenessProbeMissing
    python get_eks_cluster_audit.py --severity danger
    python get_eks_cluster_audit.py --skip-namespaces "kube-system,*-system"
    python get_eks_cluster_audit.py --fail-on danger
"""

from __future__ import annotations

import argparse
import fnmatch
import os
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).parent.parent))

from common import (
    logger,
    get_output_dir,
    get_timestamp,
    IncrementalWriter,
    make_output_filename,
    run_with_timer,
)

SERVICE = "eks-cluster-audit"
ACCOUNT_BUCKET = "local"

DEFAULT_SKIP_NAMESPACES = {"kube-node-lease", "kube-public", "kube-system", "*-system"}

ALL_CHECKS: Dict[str, Dict[str, str]] = {
    "privileged": {"category": "security", "severity": "danger"},
    "runAsRoot": {"category": "security", "severity": "warning"},
    "privilegeEscalation": {"category": "security", "severity": "danger"},
    "hostNetwork": {"category": "security", "severity": "warning"},
    "hostPID": {"category": "security", "severity": "danger"},
    "hostIPC": {"category": "security", "severity": "danger"},
    "dockerSocketMount": {"category": "security", "severity": "danger"},
    "sensitiveHostPath": {"category": "security", "severity": "warning"},
    "dangerousCapabilities": {"category": "security", "severity": "danger"},
    "insecureCapabilities": {"category": "security", "severity": "warning"},
    "automountServiceAccountToken": {"category": "security", "severity": "warning"},
    "readOnlyRootFs": {"category": "security", "severity": "warning"},
    "secretInConfigMap": {"category": "security", "severity": "warning"},
    "livenessProbeMissing": {"category": "reliability", "severity": "warning"},
    "readinessProbeMissing": {"category": "reliability", "severity": "warning"},
    "imageTagLatest": {"category": "reliability", "severity": "danger"},
    "pullPolicyNotAlways": {"category": "reliability", "severity": "warning"},
    "singleReplica": {"category": "reliability", "severity": "warning"},
    "missingPDB": {"category": "reliability", "severity": "warning"},
    "missingTopologySpread": {"category": "reliability", "severity": "warning"},
    "serviceNoMatchingPods": {"category": "reliability", "severity": "warning"},
    "ingressNoMatchingService": {"category": "reliability", "severity": "warning"},
    "cpuRequestMissing": {"category": "efficiency", "severity": "warning"},
    "memoryRequestMissing": {"category": "efficiency", "severity": "warning"},
    "cpuLimitMissing": {"category": "efficiency", "severity": "warning"},
    "memoryLimitMissing": {"category": "efficiency", "severity": "warning"},
    "releasedPV": {"category": "efficiency", "severity": "warning"},
}

DANGEROUS_CAPS = {"SYS_ADMIN", "NET_ADMIN", "ALL"}
INSECURE_CAPS = {"NET_RAW", "SYS_PTRACE", "MKNOD", "DAC_OVERRIDE"}
SENSITIVE_HOST_PATHS = ("/etc", "/proc", "/sys", "/var/run", "/var/log", "/root")
SEVERITY_RANK = {"warning": 1, "danger": 2}
WORKLOAD_PROBE_KINDS = {"Deployment", "StatefulSet", "DaemonSet"}
SENSITIVE_KEY_PATTERNS = (
    "password", "passwd", "api_key", "apikey", "api-key",
    "private_key", "privatekey", "private-key",
)
VALUE_GATED_SENSITIVE_KEY_PATTERNS = ("token", "secret", "credential", "auth")


def image_tag(image: str) -> str:
    if not image:
        return ""
    if "@" in image:
        return image.split("@", 1)[1]
    last_colon = image.rfind(":")
    if last_colon == -1 or image.rfind("/") > last_colon:
        return ""
    return image[last_colon + 1 :]


def tag_display(tag: str) -> str:
    return "<none>" if tag == "" else tag


def _normalize_cap(cap: str) -> str:
    c = str(cap).upper()
    return c[4:] if c.startswith("CAP_") else c


def _finding(
    kind: str,
    namespace: str,
    name: str,
    check_id: str,
    message: str,
    container: Optional[str] = None,
    severity: Optional[str] = None,
) -> Dict[str, Any]:
    meta = ALL_CHECKS[check_id]
    out: Dict[str, Any] = {
        "kind": kind,
        "namespace": namespace,
        "name": name,
        "checkID": check_id,
        "category": meta["category"],
        "severity": severity or meta["severity"],
        "message": message,
    }
    if container is not None:
        out["container"] = container
    return out


def _effectively_non_root(container_sc: Optional[dict], pod_sc: Optional[dict]) -> bool:
    run_as_non_root = None
    run_as_user = None
    if pod_sc:
        run_as_non_root = pod_sc.get("runAsNonRoot")
        run_as_user = pod_sc.get("runAsUser")
    if container_sc:
        if container_sc.get("runAsNonRoot") is not None:
            run_as_non_root = container_sc.get("runAsNonRoot")
        if container_sc.get("runAsUser") is not None:
            run_as_user = container_sc.get("runAsUser")
    if run_as_non_root is True:
        return True
    if run_as_user is not None and run_as_user != 0:
        return True
    return False


def _security_context_dict(sc: Any) -> Optional[dict]:
    if sc is None:
        return None
    if isinstance(sc, dict):
        return sc
    return {
        "runAsNonRoot": getattr(sc, "run_as_non_root", None),
        "runAsUser": getattr(sc, "run_as_user", None),
        "privileged": getattr(sc, "privileged", None),
        "allowPrivilegeEscalation": getattr(sc, "allow_privilege_escalation", None),
        "readOnlyRootFilesystem": getattr(sc, "read_only_root_filesystem", None),
        "capabilities": getattr(sc, "capabilities", None),
    }


def _cap_add_list(sc: Optional[dict]) -> List[str]:
    if not sc:
        return []
    caps = sc.get("capabilities")
    if caps is None:
        return []
    if isinstance(caps, dict):
        add = caps.get("add") or []
    else:
        add = getattr(caps, "add", None) or []
    return [_normalize_cap(c) for c in add]


def token_auto_mounted(
    pod_auto: Optional[bool],
    sa_name: str,
    namespace: str,
    sa_by_key: Optional[Dict[str, Dict[str, Any]]],
) -> bool:
    if pod_auto is not None:
        return bool(pod_auto)
    if sa_by_key is not None:
        sa = sa_by_key.get(f"{namespace}/{sa_name or 'default'}")
        if sa is not None and sa.get("automount") is False:
            return False
    return True


def check_workload(
    template: Dict[str, Any],
    enabled: Set[str],
    sa_by_key: Optional[Dict[str, Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    kind = template["kind"]
    namespace = template["namespace"]
    name = template["name"]
    pod_sc = template.get("pod_security_context")
    add = findings.append

    if "hostNetwork" in enabled and template.get("host_network"):
        add(_finding(kind, namespace, name, "hostNetwork", "Pod uses host network"))
    if "hostPID" in enabled and template.get("host_pid"):
        add(_finding(kind, namespace, name, "hostPID", "Pod uses host PID namespace"))
    if "hostIPC" in enabled and template.get("host_ipc"):
        add(_finding(kind, namespace, name, "hostIPC", "Pod uses host IPC namespace"))

    if "automountServiceAccountToken" in enabled:
        pod_auto = template.get("automount_service_account_token")
        sa_name = template.get("service_account_name") or "default"
        evaluable = pod_auto is not None or sa_by_key is not None
        if evaluable and token_auto_mounted(pod_auto, sa_name, namespace, sa_by_key):
            add(
                _finding(
                    kind, namespace, name, "automountServiceAccountToken",
                    "Service account token is auto-mounted",
                )
            )

    for vol in template.get("volumes") or []:
        host_path = vol.get("host_path")
        if not host_path:
            continue
        vol_name = vol.get("name") or ""
        if "dockerSocketMount" in enabled and any(
            s in host_path for s in ("docker.sock", "containerd.sock", "crio.sock")
        ):
            add(_finding(
                kind, namespace, name, "dockerSocketMount",
                f'Volume "{vol_name}" mounts container runtime socket {host_path}',
            ))
            continue
        if host_path == "/":
            if "sensitiveHostPath" in enabled:
                add(_finding(
                    kind, namespace, name, "sensitiveHostPath",
                    f'Volume "{vol_name}" mounts the entire host root filesystem',
                    severity="danger",
                ))
            continue
        if "sensitiveHostPath" in enabled:
            for prefix in SENSITIVE_HOST_PATHS:
                if host_path == prefix or host_path.startswith(prefix + "/"):
                    add(_finding(
                        kind, namespace, name, "sensitiveHostPath",
                        f'Volume "{vol_name}" mounts sensitive host path {host_path}',
                    ))
                    break

    for c in template.get("init_containers") or []:
        findings.extend(_check_container_security(kind, namespace, name, c, pod_sc, enabled))

    for c in template.get("containers") or []:
        findings.extend(_check_container_security(kind, namespace, name, c, pod_sc, enabled))
        findings.extend(_check_container_reliability(
            kind, namespace, name, c, enabled,
            include_probes=kind in WORKLOAD_PROBE_KINDS,
        ))
        findings.extend(_check_container_efficiency(kind, namespace, name, c, enabled))

    if kind in ("Deployment", "StatefulSet"):
        replicas = 1 if template.get("replicas") is None else template.get("replicas")
        hpa_managed = bool(template.get("hpa_managed"))
        if "singleReplica" in enabled and not hpa_managed and replicas == 1:
            add(_finding(kind, namespace, name, "singleReplica", f"{kind} has only 1 replica"))
        if "missingTopologySpread" in enabled and replicas > 1 and not template.get("has_topology_spread"):
            add(_finding(
                kind, namespace, name, "missingTopologySpread",
                f"{kind} has {replicas} replicas but no topology spread constraints",
            ))

    return findings


def _check_container_security(kind, namespace, name, c, pod_sc, enabled):
    findings = []
    cname = c.get("name") or ""
    sc = c.get("security_context")

    if "runAsRoot" in enabled and not _effectively_non_root(sc, pod_sc):
        findings.append(_finding(
            kind, namespace, name, "runAsRoot",
            f'Container "{cname}" may run as root (runAsNonRoot not set)', container=cname,
        ))
    if "privileged" in enabled and sc and sc.get("privileged") is True:
        findings.append(_finding(
            kind, namespace, name, "privileged",
            f'Container "{cname}" runs in privileged mode', container=cname,
        ))
    if "privilegeEscalation" in enabled:
        allow = None if sc is None else sc.get("allowPrivilegeEscalation")
        if allow is None or allow is True:
            findings.append(_finding(
                kind, namespace, name, "privilegeEscalation",
                f'Container "{cname}" allows privilege escalation', container=cname,
            ))
    if "readOnlyRootFs" in enabled:
        ro = None if sc is None else sc.get("readOnlyRootFilesystem")
        if ro is not True:
            findings.append(_finding(
                kind, namespace, name, "readOnlyRootFs",
                f'Container "{cname}" does not use a read-only root filesystem', container=cname,
            ))
    for cap in _cap_add_list(sc):
        if "dangerousCapabilities" in enabled and cap in DANGEROUS_CAPS:
            findings.append(_finding(
                kind, namespace, name, "dangerousCapabilities",
                f'Container "{cname}" adds dangerous capability {cap}', container=cname,
            ))
        elif "insecureCapabilities" in enabled and cap in INSECURE_CAPS:
            findings.append(_finding(
                kind, namespace, name, "insecureCapabilities",
                f'Container "{cname}" adds insecure capability {cap}', container=cname,
            ))
    return findings


def _check_container_reliability(kind, namespace, name, c, enabled, include_probes=True):
    findings = []
    cname = c.get("name") or ""
    if include_probes:
        if "readinessProbeMissing" in enabled and not c.get("readiness_probe"):
            findings.append(_finding(
                kind, namespace, name, "readinessProbeMissing",
                f'Container "{cname}" has no readiness probe', container=cname,
            ))
        if "livenessProbeMissing" in enabled and not c.get("liveness_probe"):
            findings.append(_finding(
                kind, namespace, name, "livenessProbeMissing",
                f'Container "{cname}" has no liveness probe', container=cname,
            ))
    tag = image_tag(c.get("image") or "")
    if "imageTagLatest" in enabled and tag in ("latest", ""):
        findings.append(_finding(
            kind, namespace, name, "imageTagLatest",
            f'Container "{cname}" uses image tag "{tag_display(tag)}"', container=cname,
        ))
    pull = c.get("image_pull_policy") or ""
    if "pullPolicyNotAlways" in enabled and tag in ("latest", "") and pull != "Always":
        findings.append(_finding(
            kind, namespace, name, "pullPolicyNotAlways",
            f'Container "{cname}" with mutable tag should use imagePullPolicy=Always',
            container=cname,
        ))
    return findings


def _resource_map(resources, key):
    if not resources:
        return {}
    values = resources.get(key) or {}
    return values if isinstance(values, dict) else {}


def _has_resource(resources, key, resource_name):
    values = _resource_map(resources, key)
    if resource_name not in values or values[resource_name] is None:
        return False
    return str(values[resource_name]).strip() not in ("", "0", "0m", "0Mi", "0Gi")


def _check_container_efficiency(kind, namespace, name, c, enabled):
    findings = []
    cname = c.get("name") or ""
    resources = c.get("resources")
    for check_id, section, resource_name, label in (
        ("cpuRequestMissing", "requests", "cpu", "CPU request"),
        ("memoryRequestMissing", "requests", "memory", "memory request"),
        ("cpuLimitMissing", "limits", "cpu", "CPU limit"),
        ("memoryLimitMissing", "limits", "memory", "memory limit"),
    ):
        if check_id in enabled and not _has_resource(resources, section, resource_name):
            findings.append(_finding(
                kind, namespace, name, check_id,
                f'Container "{cname}" has no {label}', container=cname,
            ))
    return findings


def summarize_findings(findings):
    by_sev = Counter(f["severity"] for f in findings)
    by_check = Counter(f["checkID"] for f in findings)
    return {
        "danger": by_sev.get("danger", 0),
        "warning": by_sev.get("warning", 0),
        "total": len(findings),
        "by_check": dict(sorted(by_check.items())),
    }


def filter_findings(findings, enabled, min_severity):
    min_rank = SEVERITY_RANK.get(min_severity or "warning", 1)
    return [
        f for f in findings
        if f["checkID"] in enabled and SEVERITY_RANK.get(f["severity"], 0) >= min_rank
    ]


def parse_label_selector(selector_obj):
    if selector_obj is None:
        return {"match_labels": {}, "match_expressions": [], "empty": True}
    if isinstance(selector_obj, dict) and (
        "match_labels" in selector_obj or "match_expressions" in selector_obj or "empty" in selector_obj
    ):
        return {
            "match_labels": dict(selector_obj.get("match_labels") or {}),
            "match_expressions": list(selector_obj.get("match_expressions") or []),
            "empty": bool(selector_obj.get("empty", False)),
        }
    ml = getattr(selector_obj, "match_labels", None)
    exprs = getattr(selector_obj, "match_expressions", None)
    if isinstance(selector_obj, dict):
        ml = selector_obj.get("matchLabels") or selector_obj.get("match_labels") or ml
        exprs = selector_obj.get("matchExpressions") or selector_obj.get("match_expressions") or exprs
    match_labels = dict(ml or {})
    match_expressions = []
    for e in exprs or []:
        if isinstance(e, dict):
            match_expressions.append({
                "key": e.get("key") or "",
                "operator": e.get("operator") or "",
                "values": list(e.get("values") or []),
            })
        else:
            match_expressions.append({
                "key": getattr(e, "key", "") or "",
                "operator": getattr(e, "operator", "") or "",
                "values": list(getattr(e, "values", None) or []),
            })
    empty = not match_labels and not match_expressions
    return {"match_labels": match_labels, "match_expressions": match_expressions, "empty": empty}


def selector_matches(selector, labels):
    if not selector or selector.get("empty"):
        return True
    labels = labels or {}
    for k, v in (selector.get("match_labels") or {}).items():
        if labels.get(k) != v:
            return False
    for expr in selector.get("match_expressions") or []:
        key = expr.get("key") or ""
        op = (expr.get("operator") or "").strip()
        values = set(expr.get("values") or [])
        has = key in labels
        val = labels.get(key)
        if op == "In":
            if not has or val not in values:
                return False
        elif op == "NotIn":
            if has and val in values:
                return False
        elif op == "Exists":
            if not has:
                return False
        elif op == "DoesNotExist":
            if has:
                return False
        else:
            return False
    return True


def namespace_skipped(ns, patterns):
    return any(ns == p or fnmatch.fnmatch(ns, p) for p in patterns)


def _container_dict(c):
    resources = getattr(c, "resources", None)
    res_dict = None
    if resources is not None:
        requests = getattr(resources, "requests", None) or {}
        limits = getattr(resources, "limits", None) or {}
        res_dict = {
            "requests": {k: str(v) for k, v in dict(requests).items()},
            "limits": {k: str(v) for k, v in dict(limits).items()},
        }
    return {
        "name": getattr(c, "name", "") or "",
        "image": getattr(c, "image", "") or "",
        "image_pull_policy": getattr(c, "image_pull_policy", None) or "",
        "security_context": _security_context_dict(getattr(c, "security_context", None)),
        "resources": res_dict,
        "liveness_probe": getattr(c, "liveness_probe", None) is not None,
        "readiness_probe": getattr(c, "readiness_probe", None) is not None,
    }


def _volumes_from_spec(spec):
    vols = []
    for v in getattr(spec, "volumes", None) or []:
        host = getattr(v, "host_path", None)
        host_path = getattr(host, "path", None) if host is not None else None
        vols.append({"name": getattr(v, "name", "") or "", "host_path": host_path})
    return vols


def normalize_pod_template(kind, namespace, name, pod_template_spec, replicas=None, hpa_managed=False):
    meta = getattr(pod_template_spec, "metadata", None)
    pod_labels = dict(getattr(meta, "labels", None) or {}) if meta is not None else {}
    spec = getattr(pod_template_spec, "spec", pod_template_spec)
    auto = getattr(spec, "automount_service_account_token", None)
    tsc = getattr(spec, "topology_spread_constraints", None) or []
    return {
        "kind": kind,
        "namespace": namespace,
        "name": name,
        "replicas": replicas,
        "pod_labels": pod_labels,
        "hpa_managed": hpa_managed,
        "has_topology_spread": len(list(tsc)) > 0,
        "containers": [_container_dict(c) for c in (getattr(spec, "containers", None) or [])],
        "init_containers": [_container_dict(c) for c in (getattr(spec, "init_containers", None) or [])],
        "pod_security_context": _security_context_dict(getattr(spec, "security_context", None)),
        "volumes": _volumes_from_spec(spec),
        "host_network": bool(getattr(spec, "host_network", False)),
        "host_pid": bool(getattr(spec, "host_pid", False)),
        "host_ipc": bool(getattr(spec, "host_ipc", False)),
        "automount_service_account_token": auto,
        "service_account_name": getattr(spec, "service_account_name", None) or "default",
    }


def get_k8s_apis(context, connect_timeout, read_timeout):
    from kubernetes import client, config
    import urllib3

    config.load_kube_config(context=context)
    configuration = client.Configuration.get_default_copy()
    configuration.retries = 0
    api_client = client.ApiClient(configuration)
    api_client.rest_client.pool_manager.connection_pool_kw["timeout"] = urllib3.util.Timeout(
        connect=connect_timeout, read=read_timeout
    )
    return {
        "core": client.CoreV1Api(api_client),
        "apps": client.AppsV1Api(api_client),
        "batch": client.BatchV1Api(api_client),
        "networking": client.NetworkingV1Api(api_client),
        "policy": client.PolicyV1Api(api_client),
        "autoscaling": client.AutoscalingV1Api(api_client),
        "configuration": configuration,
        "timeout": (connect_timeout, read_timeout),
    }


def list_contexts():
    from kubernetes import config

    contexts, active = config.list_kube_config_contexts()
    result = []
    for ctx in contexts or []:
        name = ctx.get("name")
        if not name:
            continue
        body = ctx.get("context") or {}
        result.append({
            "name": name,
            "cluster": body.get("cluster", ""),
            "user": body.get("user", ""),
            "namespace": body.get("namespace", ""),
            "active": name == (active or {}).get("name"),
        })
    return result


def _list_paged(list_fn, timeout, **kwargs):
    items = []
    cont = None
    while True:
        call_kwargs = dict(kwargs)
        call_kwargs["_request_timeout"] = timeout
        call_kwargs["limit"] = call_kwargs.get("limit", 500)
        if cont:
            call_kwargs["_continue"] = cont
        resp = list_fn(**call_kwargs)
        items.extend(resp.items or [])
        meta = getattr(resp, "metadata", None)
        cont = None
        if meta is not None:
            cont = getattr(meta, "continue_", None) or getattr(meta, "_continue", None)
            if cont is None:
                # some client versions expose `continue` via to_dict
                try:
                    cont = meta.to_dict().get("continue")
                except Exception:
                    cont = None
        if not cont:
            break
    return items


def _is_forbidden(err):
    if getattr(err, "status", None) == 403:
        return True
    body = str(err).lower()
    return "403" in body or "forbidden" in body


def _owner_is_cronjob(obj):
    refs = getattr(getattr(obj, "metadata", None), "owner_references", None) or []
    return any((getattr(ref, "kind", None) or "") == "CronJob" for ref in refs)


def _job_completed(job):
    status = getattr(job, "status", None)
    if status is None:
        return False
    if getattr(status, "completion_time", None) is not None:
        return True
    succeeded = getattr(status, "succeeded", None) or 0
    completions = getattr(getattr(job, "spec", None), "completions", None) or 1
    return succeeded >= completions


def collect_service_accounts(core, namespaces, timeout):
    sa_by_key = {}
    errors = []
    wanted = set(namespaces)
    try:
        for sa in _list_paged(core.list_service_account_for_all_namespaces, timeout):
            ns = sa.metadata.namespace
            if ns not in wanted:
                continue
            sa_by_key[f"{ns}/{sa.metadata.name}"] = {"automount": sa.automount_service_account_token}
    except Exception as e:
        for ns in namespaces:
            try:
                for sa in _list_paged(core.list_namespaced_service_account, timeout, namespace=ns):
                    sa_by_key[f"{ns}/{sa.metadata.name}"] = {
                        "automount": sa.automount_service_account_token
                    }
            except Exception as ne:
                errors.append(f"{ns}/serviceaccounts: {ne}")
        if not sa_by_key and not errors:
            errors.append(f"serviceaccounts: {e}")
    return sa_by_key, errors


def collect_hpa_targets(autoscaling, namespaces, timeout):
    targets = set()
    errors = []
    wanted = set(namespaces)
    try:
        for h in _list_paged(autoscaling.list_horizontal_pod_autoscaler_for_all_namespaces, timeout):
            ns = h.metadata.namespace
            if ns not in wanted:
                continue
            ref = h.spec.scale_target_ref
            kind = getattr(ref, "kind", "") or ""
            name = getattr(ref, "name", "") or ""
            if kind and name:
                targets.add(f"{kind}/{ns}/{name}")
    except Exception as e:
        for ns in namespaces:
            try:
                for h in _list_paged(
                    autoscaling.list_namespaced_horizontal_pod_autoscaler, timeout, namespace=ns
                ):
                    ref = h.spec.scale_target_ref
                    kind = getattr(ref, "kind", "") or ""
                    name = getattr(ref, "name", "") or ""
                    if kind and name:
                        targets.add(f"{kind}/{ns}/{name}")
            except Exception as ne:
                errors.append(f"{ns}/hpa: {ne}")
        if not targets and not errors:
            errors.append(f"hpa: {e}")
    return targets, errors


def _collect_kind_all_or_ns(all_fn, ns_fn, namespaces, timeout, errors, label):
    wanted = set(namespaces)
    items = []
    try:
        for obj in _list_paged(all_fn, timeout):
            ns = obj.metadata.namespace
            if ns in wanted:
                items.append(obj)
        return items
    except Exception as e:
        for ns in namespaces:
            try:
                items.extend(_list_paged(ns_fn, timeout, namespace=ns))
            except Exception as ne:
                errors.append(f"{ns}/{label}: {ne}")
        if not items:
            errors.append(f"{label}: {e}")
        return items


def collect_templates(apps, batch, namespaces, timeout, hpa_targets=None):
    templates = []
    errors = []
    hpa_targets = hpa_targets or set()

    for d in _collect_kind_all_or_ns(
        apps.list_deployment_for_all_namespaces,
        apps.list_namespaced_deployment,
        namespaces, timeout, errors, "deployments",
    ):
        ns = d.metadata.namespace
        replicas = d.spec.replicas if d.spec.replicas is not None else 1
        key = f"Deployment/{ns}/{d.metadata.name}"
        templates.append(normalize_pod_template(
            "Deployment", ns, d.metadata.name, d.spec.template,
            replicas=replicas, hpa_managed=key in hpa_targets,
        ))

    for s in _collect_kind_all_or_ns(
        apps.list_stateful_set_for_all_namespaces,
        apps.list_namespaced_stateful_set,
        namespaces, timeout, errors, "statefulsets",
    ):
        ns = s.metadata.namespace
        replicas = s.spec.replicas if s.spec.replicas is not None else 1
        key = f"StatefulSet/{ns}/{s.metadata.name}"
        templates.append(normalize_pod_template(
            "StatefulSet", ns, s.metadata.name, s.spec.template,
            replicas=replicas, hpa_managed=key in hpa_targets,
        ))

    for d in _collect_kind_all_or_ns(
        apps.list_daemon_set_for_all_namespaces,
        apps.list_namespaced_daemon_set,
        namespaces, timeout, errors, "daemonsets",
    ):
        templates.append(normalize_pod_template(
            "DaemonSet", d.metadata.namespace, d.metadata.name, d.spec.template,
        ))

    for j in _collect_kind_all_or_ns(
        batch.list_job_for_all_namespaces,
        batch.list_namespaced_job,
        namespaces, timeout, errors, "jobs",
    ):
        if _owner_is_cronjob(j) or _job_completed(j):
            continue
        templates.append(normalize_pod_template(
            "Job", j.metadata.namespace, j.metadata.name, j.spec.template,
        ))

    for c in _collect_kind_all_or_ns(
        batch.list_cron_job_for_all_namespaces,
        batch.list_namespaced_cron_job,
        namespaces, timeout, errors, "cronjobs",
    ):
        templates.append(normalize_pod_template(
            "CronJob", c.metadata.namespace, c.metadata.name, c.spec.job_template.spec.template,
        ))

    return templates, errors


def _config_map_key_looks_secret_reference(key_lower):
    normalized = key_lower.replace("-", "_").replace(".", "_")
    return any(normalized.endswith(s) for s in (
        "secret_name", "secret_names", "secret_ref", "secret_refs",
        "secret_reference", "secret_references",
    ))


def _config_map_key_always_sensitive(key_lower):
    compact = re.sub(r"[_\-.]", "", key_lower)
    return compact == "secret" or compact == "clientsecret" or compact.endswith("clientsecret")


def _config_map_value_looks_sensitive(value):
    v = (value or "").strip()
    if not v:
        return False
    if v.lower() in {
        "true", "false", "yes", "no", "on", "off", "enabled", "disabled",
        "none", "null", "nil", "basic", "bearer", "oauth", "oauth2", "oidc", "anonymous",
    }:
        return False
    low = v.lower()
    if low.startswith("bearer "):
        v = v[7:].strip()
    if low.startswith("basic "):
        v = v[6:].strip()
    try:
        u = urlparse(v)
        if u.scheme and u.netloc and u.username is not None:
            return True
    except Exception:
        pass
    if v.startswith("$(") or v.startswith("${") or v.startswith("/"):
        return False
    if "://" in v.split("/", 1)[0]:
        return False
    if "-----BEGIN " in v:
        return True
    parts = v.split(".")
    if len(parts) == 3 and parts[0].startswith("eyJ"):
        return True
    if len(v) < 16 or any(ch in v for ch in " \t\r\n"):
        return False
    classes = 0
    if re.search(r"[a-z]", v):
        classes += 1
    if re.search(r"[A-Z]", v):
        classes += 1
    if re.search(r"[0-9]", v):
        classes += 1
    if re.search(r"[!-/:-@[-`{-~]", v):
        classes += 1
    return len(v) >= 20 and classes >= 2


def config_map_entry_looks_sensitive(key, value):
    key_lower = key.lower()
    if _config_map_key_looks_secret_reference(key_lower):
        return False
    if _config_map_key_always_sensitive(key_lower):
        return True
    for pattern in SENSITIVE_KEY_PATTERNS:
        if pattern in key_lower:
            return True
    for pattern in VALUE_GATED_SENSITIVE_KEY_PATTERNS:
        if pattern in key_lower:
            return _config_map_value_looks_sensitive(value)
    return False


def check_missing_pdb(templates, pdbs, enabled, skip_namespaces):
    if "missingPDB" not in enabled:
        return []
    findings = []
    for t in templates:
        if t["kind"] not in ("Deployment", "StatefulSet") or t["namespace"] in skip_namespaces:
            continue
        replicas = 1 if t.get("replicas") is None else t.get("replicas")
        if replicas <= 1:
            continue
        labels = t.get("pod_labels") or {}
        covered = any(
            pdb["namespace"] == t["namespace"]
            and selector_matches(pdb.get("selector") or {"empty": True}, labels)
            for pdb in pdbs
        )
        if not covered:
            findings.append(_finding(
                t["kind"], t["namespace"], t["name"], "missingPDB",
                f'{t["kind"]} has {replicas} replicas but no PodDisruptionBudget',
            ))
    return findings


def check_service_no_matching_pods(services, pods, enabled, skip_namespaces):
    if "serviceNoMatchingPods" not in enabled:
        return []
    findings = []
    pods_by_ns = {}
    for p in pods:
        pods_by_ns.setdefault(p["namespace"], []).append(p)
    for svc in services:
        if svc["namespace"] in skip_namespaces:
            continue
        selector = svc.get("selector") or {}
        if not selector or svc.get("type") == "ExternalName":
            continue
        matched = any(
            all(p.get("labels", {}).get(k) == v for k, v in selector.items())
            for p in pods_by_ns.get(svc["namespace"], [])
        )
        if not matched:
            findings.append(_finding(
                "Service", svc["namespace"], svc["name"], "serviceNoMatchingPods",
                "Service selector matches no pods",
            ))
    return findings


def _alb_action_backends(annotations):
    out = {"use-annotation"}
    for key in (annotations or {}):
        if key.startswith("alb.ingress.kubernetes.io/actions."):
            out.add(key.split("actions.", 1)[1])
        if key.startswith("alb.ingress.kubernetes.io/conditions."):
            out.add(key.split("conditions.", 1)[1])
    return out


def check_ingress_no_matching_service(ingresses, service_names, enabled, skip_namespaces):
    if "ingressNoMatchingService" not in enabled:
        return []
    findings = []
    for ing in ingresses:
        if ing["namespace"] in skip_namespaces:
            continue
        skip_backends = _alb_action_backends(ing.get("annotations"))
        for svc_name in ing.get("backend_services") or []:
            if svc_name in skip_backends:
                continue
            if f'{ing["namespace"]}/{svc_name}' not in service_names:
                findings.append(_finding(
                    "Ingress", ing["namespace"], ing["name"], "ingressNoMatchingService",
                    f'Ingress references non-existent Service "{svc_name}"',
                ))
    return findings


def check_secret_in_configmap(configmaps, enabled, skip_namespaces):
    if "secretInConfigMap" not in enabled:
        return []
    findings = []
    for cm in configmaps:
        if cm["namespace"] in skip_namespaces:
            continue
        for key, value in (cm.get("data") or {}).items():
            if config_map_entry_looks_sensitive(key, value or ""):
                findings.append(_finding(
                    "ConfigMap", cm["namespace"], cm["name"], "secretInConfigMap",
                    f'ConfigMap key "{key}" may contain sensitive data — use a Secret instead',
                ))
    return findings


def check_released_pv(pvs, enabled):
    if "releasedPV" not in enabled:
        return []
    findings = []
    for pv in pvs:
        phase = pv.get("phase") or ""
        policy = pv.get("reclaim_policy") or ""
        if phase == "Failed":
            findings.append(_finding(
                "PersistentVolume", "", pv["name"], "releasedPV",
                f"Failed PV: reclaiming the volume failed after its claim was deleted (reclaim policy {policy}).",
            ))
        elif phase == "Released":
            msg = (
                "Released PV is kept after its claim was deleted (reclaim policy Retain)."
                if policy == "Retain"
                else f"Released PV deletion has not completed (reclaim policy {policy or 'Delete'})."
            )
            findings.append(_finding("PersistentVolume", "", pv["name"], "releasedPV", msg))
    return findings


def collect_cluster_extras(apis, namespaces, enabled, namespace_filter):
    core, networking, policy = apis["core"], apis["networking"], apis["policy"]
    timeout = apis["timeout"]
    errors = []
    failed_kinds_by_ns = {}
    wanted = set(namespaces)
    out = {
        "pdbs": [], "services": [], "pods": [], "ingresses": [], "configmaps": [],
        "pvs": [], "service_names": set(), "failed_kinds_by_ns": failed_kinds_by_ns,
    }

    def mark_failed(ns, kind, err):
        errors.append(f"{ns}/{kind}: {err}")
        failed_kinds_by_ns.setdefault(ns, set()).add(kind)

    if "missingPDB" in enabled:
        try:
            for pdb in _list_paged(policy.list_pod_disruption_budget_for_all_namespaces, timeout):
                if pdb.metadata.namespace not in wanted:
                    continue
                out["pdbs"].append({
                    "namespace": pdb.metadata.namespace,
                    "name": pdb.metadata.name,
                    "selector": parse_label_selector(pdb.spec.selector),
                })
        except Exception as e:
            for ns in namespaces:
                try:
                    for pdb in _list_paged(policy.list_namespaced_pod_disruption_budget, timeout, namespace=ns):
                        out["pdbs"].append({
                            "namespace": ns,
                            "name": pdb.metadata.name,
                            "selector": parse_label_selector(pdb.spec.selector),
                        })
                except Exception as ne:
                    mark_failed(ns, "pdb", ne)
            if not out["pdbs"]:
                errors.append(f"pdb: {e}")

    need_svc = "serviceNoMatchingPods" in enabled or "ingressNoMatchingService" in enabled
    if need_svc:
        try:
            for svc in _list_paged(core.list_service_for_all_namespaces, timeout):
                ns = svc.metadata.namespace
                if ns not in wanted:
                    continue
                out["services"].append({
                    "namespace": ns, "name": svc.metadata.name,
                    "selector": dict(svc.spec.selector or {}), "type": svc.spec.type,
                })
                out["service_names"].add(f"{ns}/{svc.metadata.name}")
        except Exception as e:
            for ns in namespaces:
                try:
                    for svc in _list_paged(core.list_namespaced_service, timeout, namespace=ns):
                        out["services"].append({
                            "namespace": ns, "name": svc.metadata.name,
                            "selector": dict(svc.spec.selector or {}), "type": svc.spec.type,
                        })
                        out["service_names"].add(f"{ns}/{svc.metadata.name}")
                except Exception as ne:
                    mark_failed(ns, "services", ne)
            if not out["services"]:
                errors.append(f"services: {e}")

    if "serviceNoMatchingPods" in enabled:
        try:
            for pod in _list_paged(core.list_pod_for_all_namespaces, timeout):
                if pod.metadata.namespace not in wanted:
                    continue
                out["pods"].append({
                    "namespace": pod.metadata.namespace,
                    "name": pod.metadata.name,
                    "labels": dict(pod.metadata.labels or {}),
                })
        except Exception as e:
            for ns in namespaces:
                try:
                    for pod in _list_paged(core.list_namespaced_pod, timeout, namespace=ns):
                        out["pods"].append({
                            "namespace": ns,
                            "name": pod.metadata.name,
                            "labels": dict(pod.metadata.labels or {}),
                        })
                except Exception as ne:
                    mark_failed(ns, "pods", ne)
            if not out["pods"]:
                errors.append(f"pods: {e}")

    if "ingressNoMatchingService" in enabled:
        try:
            for ing in _list_paged(networking.list_ingress_for_all_namespaces, timeout):
                ns = ing.metadata.namespace
                if ns not in wanted:
                    continue
                backends = []
                spec = ing.spec
                if spec.default_backend and spec.default_backend.service:
                    backends.append(spec.default_backend.service.name)
                for rule in spec.rules or []:
                    if not rule.http:
                        continue
                    for path in rule.http.paths or []:
                        if path.backend and path.backend.service and path.backend.service.name:
                            backends.append(path.backend.service.name)
                out["ingresses"].append({
                    "namespace": ns, "name": ing.metadata.name,
                    "backend_services": sorted(set(backends)),
                    "annotations": dict(ing.metadata.annotations or {}),
                })
        except Exception as e:
            for ns in namespaces:
                try:
                    for ing in _list_paged(networking.list_namespaced_ingress, timeout, namespace=ns):
                        backends = []
                        spec = ing.spec
                        if spec.default_backend and spec.default_backend.service:
                            backends.append(spec.default_backend.service.name)
                        for rule in spec.rules or []:
                            if not rule.http:
                                continue
                            for path in rule.http.paths or []:
                                if path.backend and path.backend.service and path.backend.service.name:
                                    backends.append(path.backend.service.name)
                        out["ingresses"].append({
                            "namespace": ns, "name": ing.metadata.name,
                            "backend_services": sorted(set(backends)),
                            "annotations": dict(ing.metadata.annotations or {}),
                        })
                except Exception as ne:
                    mark_failed(ns, "ingresses", ne)
            if not out["ingresses"]:
                errors.append(f"ingresses: {e}")

    if "secretInConfigMap" in enabled:
        try:
            for cm in _list_paged(core.list_config_map_for_all_namespaces, timeout):
                ns = cm.metadata.namespace
                if ns not in wanted:
                    continue
                data = dict(cm.data or {})
                sensitive = {k: v for k, v in data.items() if config_map_entry_looks_sensitive(k, v or "")}
                if sensitive:
                    out["configmaps"].append({"namespace": ns, "name": cm.metadata.name, "data": sensitive})
        except Exception as e:
            for ns in namespaces:
                try:
                    for cm in _list_paged(core.list_namespaced_config_map, timeout, namespace=ns):
                        data = dict(cm.data or {})
                        sensitive = {
                            k: v for k, v in data.items()
                            if config_map_entry_looks_sensitive(k, v or "")
                        }
                        if sensitive:
                            out["configmaps"].append({
                                "namespace": ns, "name": cm.metadata.name, "data": sensitive,
                            })
                except Exception as ne:
                    mark_failed(ns, "configmaps", ne)
            if not out["configmaps"]:
                errors.append(f"configmaps: {e}")

    if "releasedPV" in enabled and not namespace_filter:
        try:
            for pv in _list_paged(core.list_persistent_volume, timeout):
                out["pvs"].append({
                    "name": pv.metadata.name,
                    "phase": pv.status.phase,
                    "reclaim_policy": pv.spec.persistent_volume_reclaim_policy,
                })
        except Exception as e:
            errors.append(f"persistentvolumes: {e}")

    return out, errors


def run_cluster_checks(templates, extras, enabled, skip_namespaces):
    failed = extras.get("failed_kinds_by_ns") or {}
    skip_pdb = set(skip_namespaces) | {ns for ns, k in failed.items() if "pdb" in k}
    skip_svc = set(skip_namespaces) | {
        ns for ns, k in failed.items() if "pods" in k or "services" in k
    }
    skip_ing = set(skip_namespaces) | {
        ns for ns, k in failed.items() if "services" in k or "ingresses" in k
    }
    skip_cm = set(skip_namespaces) | {ns for ns, k in failed.items() if "configmaps" in k}

    findings = []
    findings.extend(check_missing_pdb(templates, extras.get("pdbs") or [], enabled, skip_pdb))
    findings.extend(check_service_no_matching_pods(
        extras.get("services") or [], extras.get("pods") or [], enabled, skip_svc,
    ))
    findings.extend(check_ingress_no_matching_service(
        extras.get("ingresses") or [], extras.get("service_names") or set(), enabled, skip_ing,
    ))
    findings.extend(check_secret_in_configmap(extras.get("configmaps") or [], enabled, skip_cm))
    findings.extend(check_released_pv(extras.get("pvs") or [], enabled))
    return findings


def audit_context(
    ctx, *, namespace_filter, skip_namespaces, enabled_checks, min_severity,
    connect_timeout, read_timeout,
):
    name = ctx["name"]
    result = {
        "status": "ok",
        "cluster": ctx.get("cluster", ""),
        "user": ctx.get("user", ""),
        "summary": {"danger": 0, "warning": 0, "total": 0, "by_check": {}},
        "findings": [],
        "errors": [],
        "workloads_scanned": 0,
        "namespaces_scanned": 0,
    }

    try:
        apis = get_k8s_apis(name, connect_timeout, read_timeout)
        result["server"] = getattr(apis["configuration"], "host", "") or ""
    except Exception as e:
        result["status"] = "unreachable"
        result["error"] = f"kubeconfig/client: {e}"
        return result

    core_v1 = apis["core"]
    timeout = apis["timeout"]
    namespaces = []

    try:
        ns_list = core_v1.list_namespace(_request_timeout=timeout)
        for item in ns_list.items:
            ns = item.metadata.name
            if namespace_filter:
                if ns != namespace_filter:
                    continue
            elif namespace_skipped(ns, skip_namespaces):
                continue
            namespaces.append(ns)
    except Exception as e:
        fallback = namespace_filter or ctx.get("namespace")
        if fallback:
            logger.warning(f"   list_namespace failed ({e}); falling back to namespace {fallback}")
            namespaces = [fallback]
        else:
            result["status"] = "unreachable"
            result["error"] = str(e)
            return result

    if namespace_filter and not namespaces:
        result["status"] = "error"
        result["error"] = f"namespace {namespace_filter!r} not found"
        return result
    if not namespaces:
        result["status"] = "error"
        result["error"] = "no namespaces to scan (all skipped or empty)"
        return result

    errors = []
    hpa_targets = set()
    if "singleReplica" in enabled_checks:
        hpa_targets, hpa_errors = collect_hpa_targets(apis["autoscaling"], namespaces, timeout)
        errors.extend(hpa_errors)

    sa_by_key = None
    if "automountServiceAccountToken" in enabled_checks:
        sa_by_key, sa_errors = collect_service_accounts(core_v1, namespaces, timeout)
        errors.extend(sa_errors)
        if sa_errors and not sa_by_key:
            sa_by_key = None

    templates, tpl_errors = collect_templates(
        apis["apps"], apis["batch"], namespaces, timeout, hpa_targets=hpa_targets,
    )
    errors.extend(tpl_errors)

    extras, extra_errors = collect_cluster_extras(
        apis, namespaces, enabled_checks, namespace_filter,
    )
    errors.extend(extra_errors)

    result["errors"] = errors
    result["namespaces_scanned"] = len(namespaces)
    result["workloads_scanned"] = len(templates)

    findings = []
    for t in templates:
        try:
            findings.extend(check_workload(t, enabled_checks, sa_by_key=sa_by_key))
        except Exception as e:
            errors.append(f"check {t.get('kind')}/{t.get('namespace')}/{t.get('name')}: {e}")

    try:
        findings.extend(run_cluster_checks(templates, extras, enabled_checks, set()))
    except Exception as e:
        errors.append(f"cluster_checks: {e}")

    result["errors"] = errors
    findings = filter_findings(findings, enabled_checks, min_severity)
    findings.sort(key=lambda f: (
        f["severity"] != "danger", f["namespace"], f["kind"], f["name"],
        f["checkID"], f.get("container") or "",
    ))
    result["findings"] = findings
    result["summary"] = summarize_findings(findings)

    if errors and not templates and not findings:
        result["status"] = "error"
        result["error"] = f"{len(errors)} collection error(s); no workloads scanned"
    elif errors:
        result["status"] = "partial"
    return result


def parse_checks(raw):
    if not raw:
        return set(ALL_CHECKS.keys())
    parts = [p.strip() for p in raw.split(",") if p.strip()]
    unknown = [p for p in parts if p not in ALL_CHECKS]
    if unknown:
        raise SystemExit(
            f"Unknown check ID(s): {', '.join(unknown)}. "
            f"Choose from: {', '.join(sorted(ALL_CHECKS))}"
        )
    return set(parts)


def parse_skip_namespaces(raw):
    if raw is None:
        return set(DEFAULT_SKIP_NAMESPACES)
    return {p.strip() for p in raw.split(",") if p.strip()}


def kubeconfig_path():
    return os.environ.get("KUBECONFIG") or os.path.expanduser("~/.kube/config")


def main():
    parser = argparse.ArgumentParser(
        description="Audit kubeconfig clusters with Radar-inspired posture checks"
    )
    parser.add_argument("--context", "-c", action="append", dest="contexts", default=None,
                        help="Audit only this context (repeatable). Default: all contexts.")
    parser.add_argument("--namespace", "-n", default=None,
                        help="Scan only this namespace (overrides default skips)")
    parser.add_argument("--skip-namespaces", default=None,
                        help=f"Comma-separated namespaces/globs to skip (default: {','.join(sorted(DEFAULT_SKIP_NAMESPACES))})")
    parser.add_argument("--checks", default=None,
                        help="Comma-separated check ID allowlist (default: all checks)")
    parser.add_argument("--severity", choices=["danger", "warning"], default=None,
                        help="Minimum severity to include (danger excludes warnings)")
    parser.add_argument("--connect-timeout", type=float, default=5.0,
                        help="API connect timeout seconds (default: 5)")
    parser.add_argument("--read-timeout", type=float, default=30.0,
                        help="API read timeout seconds (default: 30)")
    parser.add_argument("--profile", "-p", default=None,
                        help="Optional AWS profile label for output metadata only")
    parser.add_argument("--parallel", type=int, default=4,
                        help="Max concurrent contexts (default: 4)")
    parser.add_argument("--fail-on", choices=["danger", "warning", "unreachable", "partial"],
                        default=None, help="Exit non-zero when this condition is met")
    args = parser.parse_args()

    try:
        from kubernetes import config  # noqa: F401
    except ImportError:
        logger.error("Missing dependency: pip install kubernetes")
        sys.exit(1)

    enabled = parse_checks(args.checks)
    skip_ns = parse_skip_namespaces(args.skip_namespaces)
    timestamp = get_timestamp()
    kcfg = kubeconfig_path()

    try:
        all_contexts = list_contexts()
    except Exception as e:
        logger.error(f"Failed to read kubeconfig ({kcfg}): {e}")
        sys.exit(1)
    if not all_contexts:
        logger.error("No contexts found in kubeconfig")
        sys.exit(1)

    if args.contexts:
        wanted = set(args.contexts)
        known = {c["name"] for c in all_contexts}
        missing = wanted - known
        if missing:
            logger.error(f"Unknown context(s): {', '.join(sorted(missing))}")
            sys.exit(1)
        contexts = [c for c in all_contexts if c["name"] in wanted]
    else:
        contexts = all_contexts

    logger.info(f"Auditing {len(contexts)} kubeconfig context(s)")
    logger.info(f"Checks: {len(enabled)} enabled")
    logger.info("=" * 60)

    account_id = ACCOUNT_BUCKET
    if args.profile:
        try:
            import boto3
            from botocore.config import Config as BotoConfig
            sts = boto3.Session(profile_name=args.profile).client(
                "sts",
                config=BotoConfig(connect_timeout=5, read_timeout=10, retries={"max_attempts": 1}),
            )
            account_id = sts.get_caller_identity()["Account"]
        except Exception as e:
            logger.warning(f"Could not resolve account from --profile ({e}); using '{ACCOUNT_BUCKET}'")

    output_dir = get_output_dir(account_id, SERVICE)
    writer = IncrementalWriter(output_dir, make_output_filename(SERVICE, account_id, timestamp))
    payload = {
        "generated": timestamp,
        "source": "kubeconfig",
        "kubeconfig": kcfg,
        "profile": args.profile,
        "checks_enabled": sorted(enabled),
        "skip_namespaces": sorted(skip_ns),
        "namespace_filter": args.namespace,
        "min_severity": args.severity,
        "contexts": {},
        "summary": {
            "contexts_scanned": 0,
            "contexts_ok": 0,
            "contexts_partial": 0,
            "contexts_unreachable": 0,
            "contexts_error": 0,
            "total_findings": 0,
            "danger": 0,
            "warning": 0,
            "workloads_scanned": 0,
        },
    }
    writer.update(payload)

    def _run_one(ctx):
        started = time.time()
        try:
            result = audit_context(
                ctx,
                namespace_filter=args.namespace,
                skip_namespaces=skip_ns,
                enabled_checks=enabled,
                min_severity=args.severity,
                connect_timeout=args.connect_timeout,
                read_timeout=args.read_timeout,
            )
        except Exception as e:
            result = {
                "status": "error",
                "cluster": ctx.get("cluster", ""),
                "user": ctx.get("user", ""),
                "error": str(e),
                "summary": {"danger": 0, "warning": 0, "total": 0, "by_check": {}},
                "findings": [],
                "errors": [str(e)],
                "workloads_scanned": 0,
                "namespaces_scanned": 0,
            }
        return ctx["name"], result, time.time() - started

    workers = max(1, min(args.parallel, len(contexts)))
    results = []
    if workers == 1 or len(contexts) == 1:
        for ctx in contexts:
            logger.info(f"🔍 {ctx['name']}")
            results.append(_run_one(ctx))
    else:
        logger.info(f"Parallelism: {workers}")
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futs = {pool.submit(_run_one, ctx): ctx["name"] for ctx in contexts}
            for fut in as_completed(futs):
                name, result, elapsed = fut.result()
                results.append((name, result, elapsed))
                logger.info(f"🔍 {name} finished ({elapsed:.1f}s, status={result['status']})")

    results.sort(key=lambda x: x[0])
    for name, result, elapsed in results:
        payload["contexts"][name] = result
        payload["summary"]["contexts_scanned"] += 1
        status = result.get("status")
        if status == "ok":
            payload["summary"]["contexts_ok"] += 1
        elif status == "partial":
            payload["summary"]["contexts_partial"] += 1
        elif status == "unreachable":
            payload["summary"]["contexts_unreachable"] += 1
        else:
            payload["summary"]["contexts_error"] += 1

        if status in ("ok", "partial"):
            payload["summary"]["total_findings"] += result["summary"]["total"]
            payload["summary"]["danger"] += result["summary"]["danger"]
            payload["summary"]["warning"] += result["summary"]["warning"]
            payload["summary"]["workloads_scanned"] += result.get("workloads_scanned", 0)
            logger.info(
                f"   {'✓' if status == 'ok' else '⚠'} {name}: "
                f"{result['workloads_scanned']} workloads / "
                f"{result['namespaces_scanned']} ns — "
                f"{result['summary']['danger']} danger, "
                f"{result['summary']['warning']} warning ({elapsed:.1f}s)"
            )
            if result.get("errors"):
                logger.warning(f"   ⚠️  {name}: {len(result['errors'])} collection error(s)")
        else:
            logger.warning(f"   ✗ {name}: {status}: {result.get('error', 'unknown')} ({elapsed:.1f}s)")

        writer.set_nested("contexts", name, value=result)
        writer.set("summary", payload["summary"])

    logger.info("=" * 60)
    s = payload["summary"]
    logger.info(
        f"Done: ok={s['contexts_ok']} partial={s['contexts_partial']} "
        f"unreachable={s['contexts_unreachable']} error={s['contexts_error']} / "
        f"{s['contexts_scanned']}, "
        f"{s['total_findings']} findings ({s['danger']} danger / {s['warning']} warning)"
    )
    logger.info(f"📄 Saved: {writer.filepath}")

    exit_code = 0
    if args.fail_on == "danger" and s["danger"] > 0:
        exit_code = 2
    elif args.fail_on == "warning" and (s["danger"] > 0 or s["warning"] > 0):
        exit_code = 2
    elif args.fail_on == "unreachable" and s["contexts_unreachable"] > 0:
        exit_code = 3
    elif args.fail_on == "partial" and (
        s["contexts_partial"] > 0 or s["contexts_unreachable"] > 0 or s["contexts_error"] > 0
    ):
        exit_code = 3
    elif s["contexts_unreachable"] > 0 or s["contexts_error"] > 0:
        if s["contexts_ok"] + s["contexts_partial"] == 0:
            exit_code = 1
    if exit_code:
        sys.exit(exit_code)


if __name__ == "__main__":
    run_with_timer(main)
