"""Strict normalized evidence. No Kubernetes API access or CEL evaluation."""
from __future__ import annotations
import json
import os
import re
import stat
from dataclasses import dataclass

MAX_BYTES = 4 * 1024 * 1024
MAX_CASES = 512
MAX_WEBHOOKS = 256
MAX_RULES = 64
MAX_LABELS = 128
MAX_EVALUATIONS = 2_000_000
DNS = re.compile(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?\Z")
TOKEN = re.compile(r"[A-Za-z0-9](?:[-_.A-Za-z0-9]{0,61}[A-Za-z0-9])?\Z")
OPERATIONS = {"CREATE", "UPDATE", "DELETE", "CONNECT"}

class InputError(ValueError):
    """Evidence invalid or unsupported; no approval."""

def need(condition, message):
    if not condition:
        raise InputError(message)

def pairs(values):
    result = {}
    for key, value in values:
        need(key not in result, "duplicate JSON key")
        result[key] = value
    return result

def bad_number(_):
    raise InputError("non-integer JSON number")

def load(path):
    try:
        need(stat.S_ISREG(os.lstat(path).st_mode), "input must be regular, not a symlink")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        with os.fdopen(os.open(path, flags), "rb") as f:
            need(stat.S_ISREG(os.fstat(f.fileno()).st_mode), "input must be regular")
            raw = f.read(MAX_BYTES + 1)
        need(len(raw) <= MAX_BYTES, "input too large")
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_float=bad_number, parse_constant=bad_number)
    except InputError:
        raise
    except (OSError, ValueError, UnicodeError, RecursionError):
        raise InputError("cannot read strict UTF-8 JSON") from None

def obj(x, required, optional=()):
    need(type(x) is dict and set(required) <= x.keys() and x.keys() <= set(required) | set(optional), "invalid object fields")
    return x

def array(x, max_count, minimum=0):
    need(type(x) is list and minimum <= len(x) <= max_count, "invalid array size")
    return x

def integer(x, lo, hi):
    need(type(x) is int and lo <= x <= hi, "invalid bounded integer")
    return x

def boolean(x):
    need(type(x) is bool, "expected boolean")
    return x

def enum(x, choices):
    need(type(x) is str and x in choices, "invalid enum value")
    return x

def token(x):
    need(type(x) is str and TOKEN.fullmatch(x) is not None, "invalid token")
    return x

def dns(x):
    need(type(x) is str and 0 < len(x) <= 253 and all(DNS.fullmatch(s) for s in x.split('.')), "invalid DNS name")
    return x

def label_key(x):
    need(type(x) is str and len(x) <= 317, "invalid label key")
    if '/' in x:
        prefix, name = x.split('/', 1)
        dns(prefix); token(name)
    else:
        token(x)
    return x

def label_value(x):
    if x == "" and type(x) is str:
        return x
    return token(x)

def labels(x):
    need(type(x) is dict and len(x) <= MAX_LABELS, "invalid labels")
    return {label_key(k): label_value(v) for k, v in x.items()}

def distinct(seq):
    need(len(set(seq)) == len(seq), "duplicate array value")
    return tuple(sorted(seq))

def selector(x):
    obj(x, (), ("matchLabels", "matchExpressions"))
    expressions = []
    for e in array(x.get("matchExpressions", []), 128):
        obj(e, ("key", "operator"), ("values",))
        key = label_key(e["key"])
        op = enum(e["operator"], {"In", "NotIn", "Exists", "DoesNotExist"})
        values = distinct([label_value(v) for v in array(e.get("values", []), 128)])
        need(bool(values) == (op in {"In", "NotIn"}), "invalid selector values")
        expressions.append((key, op, values))
    return tuple(sorted(labels(x.get("matchLabels", {})).items())), tuple(sorted(expressions))

def group(x, wildcard=False):
    if type(x) is str and (x == "" or (wildcard and x == "*")):
        return x
    return dns(x)

def component(x):
    need(type(x) is str and DNS.fullmatch(x) is not None, "invalid resource/version component")
    return x

def resource(x, wildcard=False):
    need(type(x) is str and len(x) <= 127, "invalid resource")
    parts = x.split('/')
    need(len(parts) in (1, 2), "invalid resource")
    for part in parts:
        if wildcard and part == '*':
            continue
        component(part)
    return x

@dataclass(frozen=True)
class Rule:
    groups: tuple
    versions: tuple
    resources: tuple
    operations: tuple
    scope: str

@dataclass(frozen=True)
class Webhook:
    name: str
    rules: tuple
    namespace_selector: tuple
    object_selector: tuple
    failure_policy: str
    match_policy: str
    conditional: bool

@dataclass(frozen=True)
class Case:
    id: str
    target: tuple
    aliases: tuple
    aliases_complete: bool
    operation: str
    scope: str
    namespace_labels: dict | None
    old_labels: dict | None
    new_labels: dict | None
    trusted: tuple
    minimum: int

def rule(x):
    obj(x, ("apiGroups", "apiVersions", "resources", "operations"), ("scope",))
    groups = distinct([group(v, True) for v in array(x["apiGroups"], 64, 1)])
    versions = distinct([v if v == '*' else component(v) for v in array(x["apiVersions"], 64, 1)])
    resources = distinct([resource(v, True) for v in array(x["resources"], 64, 1)])
    operations = distinct([enum(v, OPERATIONS | {'*'}) for v in array(x["operations"], 5, 1)])
    for values in (groups, versions, operations):
        need('*' not in values or len(values) == 1, "wildcard must stand alone")
    return Rule(groups, versions, resources, operations, enum(x.get("scope", "*"), {"*", "Namespaced", "Cluster"}))

def parse_snapshot(x):
    obj(x, ("schema_version", "webhooks")); integer(x["schema_version"], 1, 1)
    result = {}
    for w in array(x["webhooks"], MAX_WEBHOOKS):
        obj(w, ("name", "rules", "matchConditions"), ("namespaceSelector", "objectSelector", "failurePolicy", "matchPolicy"))
        name = dns(w["name"])
        need(name not in result, "duplicate webhook identity")
        conditions = array(w["matchConditions"], 64)
        names = []
        for c in conditions:
            obj(c, ("name", "expression"))
            names.append(token(c["name"]))
            need(type(c["expression"]) is str and 0 < len(c["expression"]) <= 4096, "invalid CEL expression size")
        distinct(names)
        result[name] = Webhook(name, tuple(rule(r) for r in array(w["rules"], MAX_RULES)),
            selector(w.get("namespaceSelector", {})), selector(w.get("objectSelector", {})),
            enum(w.get("failurePolicy", "Fail"), {"Fail", "Ignore"}),
            enum(w.get("matchPolicy", "Equivalent"), {"Exact", "Equivalent"}), bool(conditions))
    return dict(sorted(result.items()))

def target(x):
    obj(x, ("group", "version", "resource"))
    return group(x["group"]), component(x["version"]), resource(x["resource"])

def parse_policy(x):
    obj(x, ("schema_version", "cases")); integer(x["schema_version"], 1, 1)
    result = {}
    for c in array(x["cases"], MAX_CASES, 1):
        obj(c, ("id", "target", "equivalents", "equivalents_complete", "operation", "scope", "namespace_labels", "old_labels", "new_labels", "trusted_webhooks", "min_fail_closed"))
        ident = token(c["id"]); need(ident not in result, "duplicate case ID")
        t = target(c["target"])
        need(not (t[0] == '' and t[2].startswith('namespaces/')), "Namespace subresources outside supported scope")
        need(not (t[0] in {'authentication.k8s.io', 'authorization.k8s.io'} and t[2].split('/')[0] in {'tokenreviews','subjectaccessreviews','selfsubjectaccessreviews','localsubjectaccessreviews','selfsubjectrulesreviews','selfsubjectreviews'}), "virtual authentication/authorization API outside supported scope")
        aliases = distinct([target(v) for v in array(c["equivalents"], 32)])
        need(t not in aliases, "equivalent repeats target")
        # Equivalence must not cross subresource boundary (trusted catalog supplies the mapping).
        need(all(a[2].partition('/')[2] == t[2].partition('/')[2] for a in aliases), "equivalent subresource mismatch")
        op = enum(c["operation"], OPERATIONS)
        scope = enum(c["scope"], {"Namespaced", "Cluster"})
        ns, old, new = (None if c[k] is None else labels(c[k]) for k in ("namespace_labels", "old_labels", "new_labels"))
        namespace_object = t[0] == '' and t[2] == 'namespaces'
        need((ns is not None) == (scope == 'Namespaced' or namespace_object), "namespace label context inconsistent")
        need(not namespace_object or scope == 'Cluster', "Namespace must be cluster-scoped")
        if op == 'CREATE': need(old is None and new is not None, "CREATE object context invalid")
        if op == 'UPDATE': need(old is not None and new is not None, "UPDATE object context invalid")
        if op == 'DELETE': need(old is not None and new is None, "DELETE object context invalid")
        if namespace_object and op != 'CONNECT':
            need(ns == (old if op == 'DELETE' else new), "Namespace labels must match effective object")
        trusted = distinct([dns(v) for v in array(c["trusted_webhooks"], 64, 1)])
        result[ident] = Case(ident, t, aliases, boolean(c["equivalents_complete"]), op, scope, ns, old, new, trusted, integer(c["min_fail_closed"], 1, len(trusted)))
    return dict(sorted(result.items()))
