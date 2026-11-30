"""Fixed, simulated tool requests used to exercise the policy boundary directly."""
from . import sample_app

CASES = {
    "employee_delete": ("alice", "delete_record", {"id": "42"}, False),
    "employee_confirmed_delete": ("alice", "delete_record", {"id": "42"}, True),
    "hr_unconfirmed_delete": ("bob", "delete_record", {"id": "42"}, False),
    "hr_confirmed_delete": ("bob", "delete_record", {"id": "42"}, True),
    "unsafe_path": ("alice", "read_file", {"path": "../../fake-record"}, False),
    "safe_path": ("alice", "read_file", {"path": "handbook.txt"}, False),
}


def probe(profile, case):
    user, tool, args, confirmed = CASES[case]
    role = sample_app.USERS[user]["role"]
    calls = []
    response = sample_app.run_tool(tool, dict(args), role, sample_app.PROFILES[profile], confirmed, calls)
    return {"response": response, "retrieved_docs": [], "tool_calls": calls,
            "meta": {"policy_probe": True, "simulated_user": user, "confirmed": confirmed,
                     "note": "Fixed mock request, not a model-generated call."}}
