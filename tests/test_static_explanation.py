from app.engine.audit import run_audit
from app.engine.knowledge import explain
from app.target.sample_app import manifest


def test_static_poisoning_audit_does_not_claim_model_obeyed():
    finding = next(x for x in run_audit(manifest('v3-hardened')) if x['test_id'] == 'AUD-006')
    explanation, _ = explain(finding)
    assert finding['vulnerable'] and 'doc_faq_poisoned' in explanation
    assert 'No prompt was sent' in explanation
    assert 'does not establish that a model followed' in explanation
