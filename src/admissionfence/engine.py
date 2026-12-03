"""Conservative matching for finite, independently reviewed admission scenarios."""
from hashlib import sha256
import json
from .model import InputError, MAX_EVALUATIONS

RULES = {
    'AF001': ('critical', 'Required fail-closed webhook coverage below minimum'),
    'AF002': ('high', 'Matching trusted webhook is fail-open on invocation failure'),
    'AF003': ('high', 'Trusted webhook coverage depends on unevaluated conditions or equivalence'),
    'AF004': ('high', 'Trusted webhook absent or not matched by scenario'),
    'AF005': ('high', 'Previously definite fail-closed coverage lost'),
}
LEVELS = {'high': 1, 'critical': 2}

def selected(sel, labels):
    if sel == ((), ()):
        return True
    if labels is None:
        return False
    exact, expressions = sel
    if any(labels.get(k) != v or k not in labels for k, v in exact):
        return False
    for key, op, values in expressions:
        present = key in labels
        if op == 'In' and (not present or labels[key] not in values): return False
        if op == 'NotIn' and present and labels[key] in values: return False
        if op == 'Exists' and not present: return False
        if op == 'DoesNotExist' and present: return False
    return True

def resource_matches(pattern, resource):
    if pattern == '*/*':
        return True
    p = pattern.split('/'); r = resource.split('/')
    if len(p) != len(r):
        return False
    return all(a == '*' or a == b for a,b in zip(p,r))

def rule_matches(rule, case, target):
    group, version, resource = target
    return (('*' in rule.operations or case.operation in rule.operations)
            and (rule.scope == '*' or rule.scope == case.scope)
            and ('*' in rule.groups or group in rule.groups)
            and ('*' in rule.versions or version in rule.versions)
            and any(resource_matches(r,resource) for r in rule.resources))

def classify(case, webhook, budget):
    if webhook is None: return 'absent', 'missing trusted identity'
    if case.target[0] == 'admissionregistration.k8s.io' and case.target[2].split('/')[0] in ('validatingwebhookconfigurations','mutatingwebhookconfigurations'):
        return 'excluded', 'webhook configurations exempt from webhook admission'
    budget[0] -= 1 + len(webhook.namespace_selector[0]) + len(webhook.namespace_selector[1]) + 2 * (len(webhook.object_selector[0]) + len(webhook.object_selector[1]))
    if budget[0] < 0: raise InputError('evaluation budget exceeded; no approval')
    if case.namespace_labels is not None and not selected(webhook.namespace_selector, case.namespace_labels):
        return 'excluded', 'namespace selector'
    if webhook.object_selector != ((), ()) and not any(selected(webhook.object_selector, x) for x in (case.old_labels, case.new_labels)):
        return 'excluded', 'object selector'
    candidates = (case.target,) + (case.aliases if webhook.match_policy == 'Equivalent' else ())
    matched = False
    for r in webhook.rules:
        for t in candidates:
            budget[0] -= len(r.resources)
            if budget[0] < 0: raise InputError('evaluation budget exceeded; no approval')
            if rule_matches(r,case,t):
                matched = True; break
        if matched: break
    if not matched:
        if (webhook.match_policy == 'Equivalent' and not case.aliases_complete and any(
            ('*' in r.operations or case.operation in r.operations) and r.scope in ('*',case.scope) for r in webhook.rules)):
            return 'conditional', 'equivalence catalog incomplete'
        return 'excluded', 'rules do not match'
    if webhook.conditional:
        return 'conditional', 'CEL conditions not evaluated'
    if webhook.failure_policy == 'Ignore': return 'fail-open', 'failurePolicy Ignore'
    return 'fail-closed', 'definite match in modeled scenario'

def finding(rule, case, webhook=None):
    level, msg = RULES[rule]
    return {'rule':rule,'severity':level,'case':case,'webhook':webhook,'message':msg,
            'fingerprint':sha256(json.dumps([rule,case,webhook],separators=(',',':')).encode()).hexdigest()}

def evaluate(policy, webhooks):
    budget=[MAX_EVALUATIONS]; rows=[]; findings=[]
    for cid,case in policy.items():
        outcomes=[]
        for name in case.trusted:
            state, reason=classify(case,webhooks.get(name),budget)
            outcomes.append({'name':name,'state':state,'reason':reason})
            if state=='fail-open': findings.append(finding('AF002',cid,name))
            elif state=='conditional': findings.append(finding('AF003',cid,name))
            elif state in ('absent','excluded'): findings.append(finding('AF004',cid,name))
        count=sum(x['state']=='fail-closed' for x in outcomes)
        if count<case.minimum: findings.append(finding('AF001',cid))
        rows.append({'id':cid,'min_fail_closed':case.minimum,'fail_closed':count,'outcomes':outcomes})
    return rows,findings

def report(policy, candidate, threshold='high', baseline=None):
    rows,absolute=evaluate(policy,candidate)
    findings=absolute[:]; details={}
    if baseline is not None:
        old_rows,old_findings=evaluate(policy,baseline)
        fingerprints={f['fingerprint'] for f in old_findings}
        findings=[f for f in absolute if f['fingerprint'] not in fingerprints]
        for old,new in zip(old_rows,rows):
            before={x['name'] for x in old['outcomes'] if x['state']=='fail-closed'}
            after={x['name'] for x in new['outcomes'] if x['state']=='fail-closed'}
            findings.extend(finding('AF005',new['id'],name) for name in sorted(before-after))
        details={'baseline_finding_count':len(old_findings),'candidate_finding_count':len(absolute),'candidate_findings':absolute,'baseline_cases':old_rows}
    blocked=threshold!='none' and any(LEVELS[f['severity']]>=LEVELS[threshold] for f in findings)
    return {'schema_version':1,'mode':'audit' if baseline is None else 'compare','threshold':threshold,'gate':'blocked' if blocked else 'passed','finding_count':len(findings),'findings':findings,'cases':rows,**details}

def sarif(data):
    return {'version':'2.1.0','$schema':'https://json.schemastore.org/sarif-2.1.0.json','runs':[{
        'tool':{'driver':{'name':'AdmissionFence','rules':[{'id':k,'shortDescription':{'text':v[1]}} for k,v in RULES.items()]}},
        'properties':{'gate':data['gate'],'mode':data['mode'],'finding_count':data['finding_count']},
        'results':[{'ruleId':f['rule'],'level':'error' if f['severity']=='critical' else 'warning','message':{'text':f['message']},'partialFingerprints':{'admissionfence/v1':f['fingerprint']},'properties':{'case':f['case'],'webhook':f['webhook']}} for f in data['findings']]}]}
