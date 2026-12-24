"""Use the verified source inventory of the observed execution profile."""
from pathlib import Path
import json
import runpy
import lab


def for_cases(root, observed, cases, source_pins, scratch):
    """Derive the portable inventory once; never union different platform hashes."""
    result = {}
    derived_profile = None
    derived_pins = None
    for tag in cases:
        case = (observed / tag).resolve(strict=True)
        lab.require(case.parent == observed, "case source escaped input root")
        sealed = lab.read_json(case / "files.json")
        capability = case / "capability.json"
        if not capability.exists() and "capability.json" not in sealed:
            result[tag] = set(source_pins.values())
            continue
        profile = json.loads(lab.checked_file(case, "capability.json", sealed, 65536))
        lab.require(isinstance(profile, dict), "invalid observed execution profile")
        if derived_profile is None:
            repository = root.parent
            portable = Path(__file__).resolve().parents[1] / "portable" / "prepare.py"
            lab.require(root.name == "environments" and portable.is_file(),
                        "portable profile requires the complete benchmark repository")
            # Execute the bundled derivation, not executable code from --root.
            # The authoritative portable derivation independently validates the
            # original inventory, approved overlay lock, and every replacement.
            derive = runpy.run_path(str(portable))["derive"]
            effective = derive(repository, scratch / "portable-source")
            derived_profile = lab.read_json(effective / "portable-profile.json")
            derived_pins = set(lab.source_manifest(effective).values())
        lab.require(profile == derived_profile, "observed execution profile differs from verified portable source")
        result[tag] = derived_pins.copy()
    return result
