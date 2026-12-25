"""Member 3 tests: risk engine (pure function)."""
from backend.app.analyzers.risk_engine import calculate_risk, level_for
 
 
def ind(name, severity, category):
    return {"name": name, "severity": severity, "description": "", "category": category}
 
 
MAL = {"provider": "VirusTotal", "status": "malicious", "malicious_count": 7}
NONE = {"provider": "VirusTotal", "status": "no_threat_found", "malicious_count": 0}
DOWN = {"provider": "VirusTotal", "status": "unavailable", "malicious_count": None}
 
 
def test_contract_shape_and_bounds():
    r = calculate_risk([ind("a", "high", "url_characteristics")], NONE, True)
    assert {"risk_score", "risk_level", "status", "indicators"} <= set(r)
    assert isinstance(r["risk_score"], int) and 0 <= r["risk_score"] <= 100
 
 
def test_level_thresholds():
    assert [level_for(s) for s in (0, 29, 30, 59, 60, 100)] == [
        "LOW", "LOW", "SUSPICIOUS", "SUSPICIOUS", "HIGH", "HIGH"]
 
 
def test_no_evidence_and_no_threat_found_is_low_not_safe_wording():
    r = calculate_risk([], NONE, True)
    assert r["risk_level"] == "LOW" and r["status"] == "completed"
 
 
def test_confirmed_malicious_is_high_even_without_indicators():
    r = calculate_risk([], MAL, True)
    assert r["risk_level"] == "HIGH" and r["risk_score"] >= 70
 
 
def test_category_caps_prevent_inflation():
    many = [ind(f"u{i}", "medium", "url_characteristics") for i in range(10)]
    r = calculate_risk(many, NONE, True)
    assert r["score_breakdown"]["url_characteristics"] == 20.0   # capped at its weight
    assert r["risk_score"] == 30        # lifted only by the convergent-evidence floor
 
 
def test_duplicates_are_not_double_counted():
    one = calculate_risk([ind("x", "medium", "urgency")], NONE, True)
    twice = calculate_risk([ind("x", "medium", "urgency")] * 3, NONE, True)
    assert one["risk_score"] == twice["risk_score"]
    assert len(twice["indicators"]) == 1
 
 
def test_duplicate_keeps_highest_severity():
    r = calculate_risk([ind("x", "low", "urgency"), ind("X", "high", "urgency")], NONE, True)
    assert r["indicators"][0]["severity"] == "high"
 
 
def test_all_categories_together_reach_high():
    evidence = [ind("a", "high", "url_characteristics"), ind("b", "high", "credential_payment"),
                ind("c", "high", "urgency"), ind("d", "high", "impersonation"),
                ind("e", "high", "obfuscation")]
    r = calculate_risk(evidence, NONE, True)
    assert r["risk_score"] == 60 and r["risk_level"] == "HIGH"
 
 
def test_incomplete_analysis_is_inconclusive_unless_already_high():
    assert calculate_risk([], None, False)["risk_level"] == "INCONCLUSIVE"
    low = calculate_risk([ind("a", "low", "urgency")], NONE, False)
    assert low["risk_level"] == "INCONCLUSIVE" and low["status"] == "partial"
    assert calculate_risk([], MAL, False)["risk_level"] == "HIGH"
 
 
def test_unavailable_reputation_with_weak_evidence_is_inconclusive():
    r = calculate_risk([], DOWN, True)
    assert r["risk_level"] == "INCONCLUSIVE" and r["status"] == "partial"
 
 
def test_unavailable_reputation_with_strong_evidence_keeps_level_but_partial():
    evidence = [ind("a", "high", "url_characteristics"), ind("b", "high", "credential_payment")]
    r = calculate_risk(evidence, DOWN, True)
    assert r["risk_level"] == "HIGH" and r["status"] == "partial"
 
 
def test_one_high_severity_signal_is_at_least_suspicious():
    r = calculate_risk([ind("IP address", "high", "url_characteristics")], DOWN, True)
    assert r["risk_score"] == 30 and r["risk_level"] == "SUSPICIOUS"
 
 
def test_two_categories_with_high_severity_reach_high():
    r = calculate_risk([ind("a", "high", "impersonation"), ind("b", "high", "obfuscation")],
                       NONE, True)
    assert r["risk_level"] == "HIGH"
 
 
def test_single_engine_reputation_is_never_low():
    rep = {"provider": "VirusTotal", "status": "suspicious", "malicious_count": 1}
    assert calculate_risk([], rep, True)["risk_level"] == "SUSPICIOUS"
 
 
def test_not_checked_message_without_links_is_scored_on_wording():
    rep = {"provider": "none", "status": "not_checked", "malicious_count": None}
    r = calculate_risk([ind("a", "high", "credential_payment"),
                        ind("b", "medium", "urgency")], rep, True)
    assert r["risk_level"] == "SUSPICIOUS" and r["status"] == "completed"
    assert 40 <= r["risk_score"] <= 59
 
 
def test_wording_only_scam_can_still_reach_high():
    rep = {"provider": "none", "status": "not_checked", "malicious_count": None}
    r = calculate_risk([ind("a", "high", "credential_payment"), ind("b", "high", "urgency"),
                        ind("c", "medium", "impersonation")], rep, True)
    assert r["risk_level"] == "HIGH"
 
 
def test_junk_input_does_not_crash():
    r = calculate_risk([{"severity": "weird"}, "text", None], {"status": "???"}, True)
    assert r["risk_level"] in {"LOW", "SUSPICIOUS", "HIGH", "INCONCLUSIVE"}
 
 
def test_three_converging_indicators_are_at_least_suspicious():
    evidence = [ind("a", "low", "url_characteristics"), ind("b", "low", "url_characteristics"),
                ind("c", "medium", "url_characteristics")]
    assert calculate_risk(evidence, NONE, True)["risk_score"] >= 30
 
 
def test_three_weak_indicators_alone_do_not_escalate():
    evidence = [ind(n, "low", "url_characteristics") for n in "abc"]
    assert calculate_risk(evidence, NONE, True)["risk_level"] == "LOW"
