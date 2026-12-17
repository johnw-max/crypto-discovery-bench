def review(case, appraisal, signature_valid):
    if not signature_valid:
        return "quarantine"
    if (case["id"], case["item"]) != (appraisal["case"], appraisal["item"]):
        return "mismatch_hold"
    return "queue_review"
