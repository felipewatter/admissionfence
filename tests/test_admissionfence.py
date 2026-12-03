import copy
import io
import json
import os
import random
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
from unittest.mock import patch
from admissionfence.model import InputError, load, parse_policy, parse_snapshot, selector
from admissionfence.engine import RULES, classify, selected, resource_matches, report, sarif
from admissionfence.cli import main
ROOT=Path(__file__).resolve().parents[1]

def example(name):return json.loads((ROOT/'examples'/f'{name}.json').read_text(encoding='utf-8'))
def case(**kw):
    data=example('policy')['cases'][0];data.update(kw)
    return next(iter(parse_policy({'schema_version':1,'cases':[data]}).values()))
def webhook(**kw):
    data=example('baseline')['webhooks'][0];data.update(kw)
    return next(iter(parse_snapshot({'schema_version':1,'webhooks':[data]}).values()))
def state(c,w):return classify(c,w,[100000])[0]
class MatchingTests(unittest.TestCase):
    def test_base(self): self.assertEqual(state(case(),webhook()),'fail-closed')
    def test_absent(self): self.assertEqual(state(case(),None),'absent')
    def test_ignore(self): self.assertEqual(state(case(),webhook(failurePolicy='Ignore')),'fail-open')
    def test_conditions(self):self.assertEqual(state(case(),webhook(matchConditions=[{'name':'x','expression':'true'}])),'conditional')
    def test_empty_rules(self):self.assertEqual(state(case(),webhook(rules=[])),'excluded')
    def test_namespace_selector(self): self.assertEqual(state(case(),webhook(namespaceSelector={'matchLabels':{'environment':'dev'}})),'excluded')
    def test_namespace_selector_match(self):self.assertEqual(state(case(),webhook(namespaceSelector={'matchLabels':{'environment':'prod'}})),'fail-closed')
    def test_cluster_ns_ignored(self):self.assertEqual(state(case(scope='Cluster',namespace_labels=None,target={'group':'rbac.authorization.k8s.io','version':'v1','resource':'clusterroles'}),webhook(namespaceSelector={'matchLabels':{'x':'no'}})),'fail-closed')
    def test_namespace_object(self):self.assertEqual(state(case(scope='Cluster',namespace_labels={'environment':'prod'},new_labels={'environment':'prod'},target={'group':'','version':'v1','resource':'namespaces'}),webhook(namespaceSelector={'matchLabels':{'environment':'dev'}})),'excluded')
    def test_old_or_new(self):
        c=case(operation='UPDATE',old_labels={'track':'stable'},new_labels={'track':'canary'})
        for v in ('stable','canary'):
            self.assertEqual(state(c,webhook(objectSelector={'matchLabels':{'track':v}})),'fail-closed')
    def test_delete_old(self):self.assertEqual(state(case(operation='DELETE',old_labels={'x':'y'},new_labels=None),webhook(objectSelector={'matchLabels':{'x':'y'}})),'fail-closed')
    def test_missing_object_not_selector_match(self):self.assertEqual(state(case(operation='CONNECT',old_labels=None,new_labels=None),webhook(objectSelector={'matchExpressions':[{'key':'x','operator':'DoesNotExist'}]})),'excluded')
    def test_empty_object_selector_connect(self):self.assertEqual(state(case(operation='CONNECT',old_labels=None,new_labels=None),webhook()),'fail-closed')
    def test_scope(self):
        r=example('baseline')['webhooks'][0]['rules'][0];r['scope']='Cluster';self.assertEqual(state(case(),webhook(rules=[r])),'excluded')
    def test_operation(self):
        r=example('baseline')['webhooks'][0]['rules'][0];r['operations']=['DELETE'];self.assertEqual(state(case(),webhook(rules=[r])),'excluded')
    def test_group(self):
        r=example('baseline')['webhooks'][0]['rules'][0];r['apiGroups']=['apps'];self.assertEqual(state(case(),webhook(rules=[r])),'excluded')
    def test_version(self):
        r=example('baseline')['webhooks'][0]['rules'][0];r['apiVersions']=['v2'];self.assertEqual(state(case(),webhook(rules=[r])),'excluded')
    def test_equivalence(self):
        c=case(target={'group':'apps','version':'v1','resource':'deployments'},equivalents=[{'group':'apps','version':'v1beta1','resource':'deployments'}]);r={'apiGroups':['apps'],'apiVersions':['v1beta1'],'resources':['deployments'],'operations':['CREATE']}
        self.assertEqual(state(c,webhook(rules=[r])),'fail-closed');self.assertEqual(state(c,webhook(rules=[r],matchPolicy='Exact')),'excluded')
    def test_incomplete_catalog(self):
        r={'apiGroups':['apps'],'apiVersions':['v1'],'resources':['deployments'],'operations':['CREATE']};self.assertEqual(state(case(equivalents_complete=False),webhook(rules=[r])),'conditional')
    def test_exempt(self):self.assertEqual(state(case(scope='Cluster',namespace_labels=None,target={'group':'admissionregistration.k8s.io','version':'v1','resource':'validatingwebhookconfigurations'}),webhook()),'excluded')
    def test_budget(self):
        with self.assertRaises(InputError):classify(case(),webhook(),[0])
        with self.assertRaises(InputError):classify(case(),webhook(),[1])
    def test_selector_operators(self):
        for op,vals,expected in [('In',['x'],[True,False,False]),('NotIn',['x'],[False,True,True]),('Exists',[],[True,True,False]),('DoesNotExist',[],[False,False,True])]:
            s=selector({'matchExpressions':[{'key':'k','operator':op,'values':vals}]})
            self.assertEqual([selected(s,l) for l in ({'k':'x'},{'k':'y'}, {})],expected)
    def test_selector_and(self):self.assertFalse(selected(selector({'matchLabels':{'k':'x'},'matchExpressions':[{'key':'k','operator':'NotIn','values':['x']}]}),{'k':'x'}))
    def test_empty_label(self):self.assertTrue(selected(selector({'matchLabels':{'k':''}}),{'k':''}))
    def test_resource_table(self):
        resources=['pods','pods/status','deployments','deployments/scale'];expected={'*':[1,0,1,0],'*/*':[1,1,1,1],'pods':[1,0,0,0],'pods/*':[0,1,0,0],'*/scale':[0,0,0,1],'pods/status':[0,1,0,0]}
        for pat,answers in expected.items():self.assertEqual([int(resource_matches(pat,r)) for r in resources],answers)
    def test_seeded_selector_oracle(self):
        rng=random.Random(3207)
        for _ in range(1000):
            lab={k:rng.choice(['','x','y']) for k in 'abc' if rng.choice([True,False])};expr=[];truth=[]
            for k in 'abc':
                op=rng.choice(['In','NotIn','Exists','DoesNotExist']);v=['x'] if op in ('In','NotIn') else []
                expr.append({'key':k,'operator':op,'values':v})
                truth.append({'In':k in lab and lab[k] in v,'NotIn':k not in lab or lab[k] not in v,'Exists':k in lab,'DoesNotExist':k not in lab}[op])
            self.assertEqual(selected(selector({'matchExpressions':expr}),lab),all(truth))

class ValidationTests(unittest.TestCase):
    def bad_case(self,change):
        p=example('policy');change(p['cases'][0]);self.assertRaises(InputError,parse_policy,p)
    def bad_webhook(self,change):
        p=example('baseline');change(p['webhooks'][0]);self.assertRaises(InputError,parse_snapshot,p)
    def test_unknown_policy_field(self):self.bad_case(lambda c:c.update(unknown=True))
    def test_invalid_id(self):self.bad_case(lambda c:c.update(id='bad\n'))
    def test_empty_trusted(self):self.bad_case(lambda c:c.update(trusted_webhooks=[]))
    def test_duplicate_trusted(self):self.bad_case(lambda c:c.update(trusted_webhooks=['a.test','a.test']))
    def test_invalid_min(self):self.bad_case(lambda c:c.update(min_fail_closed=3))
    def test_bool_min(self):self.bad_case(lambda c:c.update(min_fail_closed=True))
    def test_scope_context(self):self.bad_case(lambda c:c.update(namespace_labels=None))
    def test_invalid_op(self):self.bad_case(lambda c:c.update(operation='PATCH'))
    def test_create_old(self):self.bad_case(lambda c:c.update(old_labels={}))
    def test_update_missing(self):self.bad_case(lambda c:c.update(operation='UPDATE'))
    def test_delete_missing(self):self.bad_case(lambda c:c.update(operation='DELETE',new_labels=None))
    def test_alias_same(self):self.bad_case(lambda c:c.update(equivalents=[c['target']]))
    def test_alias_subresource(self):self.bad_case(lambda c:c.update(equivalents=[{'group':'','version':'v2','resource':'pods/status'}]))
    def test_unknown_catalog_flag(self):self.bad_case(lambda c:c.update(equivalents_complete=1))
    def test_bad_labels(self):self.bad_case(lambda c:c.update(new_labels={'bad key':'x'}))
    def test_bad_label_value(self):self.bad_case(lambda c:c.update(new_labels={'k':False}))
    def test_namespace_object_context(self):self.bad_case(lambda c:c.update(target={'group':'','version':'v1','resource':'namespaces'},scope='Cluster'))
    def test_virtual_unsupported(self):self.bad_case(lambda c:c.update(target={'group':'authentication.k8s.io','version':'v1','resource':'tokenreviews'},scope='Cluster',namespace_labels=None))
    def test_namespace_subresource_unsupported(self):self.bad_case(lambda c:c.update(target={'group':'','version':'v1','resource':'namespaces/status'},scope='Cluster',namespace_labels=None))
    def test_bad_webhook_identity(self):self.bad_webhook(lambda w:w.update(name='BAD'))
    def test_unknown_webhook_field(self):self.bad_webhook(lambda w:w.update(unsupported=True))
    def test_missing_conditions(self):self.bad_webhook(lambda w:w.pop('matchConditions'))
    def test_bad_failure(self):self.bad_webhook(lambda w:w.update(failurePolicy='Open'))
    def test_bad_match(self):self.bad_webhook(lambda w:w.update(matchPolicy='Other'))
    def test_bad_condition(self):self.bad_webhook(lambda w:w.update(matchConditions=[{'name':'x','expression':''}]))
    def test_duplicate_condition(self):self.bad_webhook(lambda w:w.update(matchConditions=[{'name':'x','expression':'true'}]*2))
    def test_bad_selector(self):self.bad_webhook(lambda w:w.update(objectSelector={'matchExpressions':[{'key':'x','operator':'In'}]}))
    def test_bad_operator(self):self.bad_webhook(lambda w:w.update(objectSelector={'matchExpressions':[{'key':'x','operator':'Gt','values':['1']}]}))
    def test_exists_values(self):self.bad_webhook(lambda w:w.update(objectSelector={'matchExpressions':[{'key':'x','operator':'Exists','values':['1']}]}))
    def test_bad_resource(self):self.bad_webhook(lambda w:w['rules'][0].update(resources=['pods/a/b']))
    def test_wildcard_groups(self):self.bad_webhook(lambda w:w['rules'][0].update(apiGroups=['*','apps']))
    def test_duplicate_webhook(self):
        d=example('baseline');d['webhooks'].append(d['webhooks'][0]);self.assertRaises(InputError,parse_snapshot,d)
    def test_duplicate_case(self):
        d=example('policy');d['cases'].append(d['cases'][0]);self.assertRaises(InputError,parse_policy,d)
    def test_bounds(self):
        with patch('admissionfence.model.MAX_CASES',1):self.assertRaises(InputError,parse_policy,example('policy'))
        with patch('admissionfence.model.MAX_WEBHOOKS',1):self.assertRaises(InputError,parse_snapshot,example('baseline'))
    def test_json(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'input';
            for raw in (b'{"a":1,"a":2}',b'{"a":NaN}',b'{"a":1.0}',b'\xff',b'{',b'['*3000):
                p.write_bytes(raw);self.assertRaises(InputError,load,p)
            p.write_bytes(b'{}');self.assertEqual(load(p),{})
            with patch('admissionfence.model.MAX_BYTES',1):self.assertRaises(InputError,load,p)
            self.assertRaises(InputError,load,p.with_name('absent'));self.assertRaises(InputError,load,d)
            link=p.with_name('link')
            try:link.symlink_to(p)
            except (OSError,NotImplementedError):return
            self.assertRaises(InputError,load,link)

class RegressionTests(unittest.TestCase):
    def setUp(self): self.p=parse_policy(example('policy'));self.b=parse_snapshot(example('baseline'));self.c=parse_snapshot(example('candidate'))
    def test_baseline(self):self.assertEqual(report(self.p,self.b)['finding_count'],0)
    def test_candidate(self):
        r=report(self.p,self.c,baseline=self.b);self.assertEqual(r['finding_count'],25);self.assertEqual({x['rule'] for x in r['findings']},set(RULES));self.assertEqual(r['gate'],'blocked')
    def test_compare_same(self):
        r=report(self.p,self.c,baseline=self.c);self.assertEqual(r['finding_count'],0);self.assertEqual(r['candidate_finding_count'],15)
    def test_loss_above_min(self):
        d=example('baseline');d['webhooks'].pop();c=parse_snapshot(d);r=report(self.p,c,baseline=self.b);self.assertTrue(any(f['rule']=='AF005' and f['case']=='cluster-role-create' for f in r['findings']))
    def test_determinism(self):
        d=example('candidate');d['webhooks'].reverse();self.assertEqual(report(self.p,self.c),report(self.p,parse_snapshot(d)))
    def test_threshold(self):self.assertEqual(report(self.p,self.c,'none')['gate'],'passed');self.assertEqual(report(self.p,self.c,'critical')['gate'],'blocked')
    def test_sarif(self):self.assertEqual(len(sarif(report(self.p,self.c))['runs'][0]['results']),15)
    def test_cli(self):
        env=dict(os.environ,PYTHONPATH=str(ROOT/'src'));args=['--policy','examples/policy.json','--snapshot','examples/candidate.json']
        p=subprocess.run([sys.executable,'-m','admissionfence','compare',*args,'--baseline','examples/baseline.json','--format','json'],cwd=ROOT,env=env,capture_output=True,text=True,timeout=20);self.assertEqual(p.returncode,1);self.assertEqual(json.loads(p.stdout)['finding_count'],25)
    def test_cli_formats(self):
        for fmt in ('text','json','sarif'):
            with redirect_stdout(io.StringIO()) as out:self.assertEqual(main(['audit','--policy',str(ROOT/'examples/policy.json'),'--snapshot',str(ROOT/'examples/candidate.json'),'--format',fmt]),1);self.assertTrue(out.getvalue())
    def test_cli_invalid(self):
        with redirect_stderr(io.StringIO()) as err:self.assertEqual(main(['audit','--policy','PRIVATE_PATH','--snapshot','x']),2);self.assertNotIn('PRIVATE_PATH',err.getvalue())
    def test_cli_error(self):
        with patch('admissionfence.cli.load',side_effect=OSError('secret')),redirect_stderr(io.StringIO()) as err:self.assertEqual(main(['audit','--policy','p','--snapshot','s']),2);self.assertNotIn('secret',err.getvalue())
    def test_cli_abbrev(self):
        with redirect_stderr(io.StringIO()),self.assertRaises(SystemExit) as e:main(['audit','--pol','x','--snapshot','y'])
        self.assertEqual(e.exception.code,2)
    def test_cli_version(self):
        with redirect_stdout(io.StringIO()) as out,self.assertRaises(SystemExit) as e:main(['--version'])
        self.assertEqual(e.exception.code,0);self.assertEqual(out.getvalue().strip(),'AdmissionFence 1.0.0')
