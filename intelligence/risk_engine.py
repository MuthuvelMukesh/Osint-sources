def assess_risk(indicators: list[dict]) -> dict:
    return {
        "level": "UNVERIFIED" if not indicators else "REVIEW_REQUIRED",
        "indicator_count": len(indicators),
        "note": "Risk is not scored automatically; review source evidence.",
    }

