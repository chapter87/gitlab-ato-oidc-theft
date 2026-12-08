"""Mutation test: plant one small bug in parse.py at a time and confirm a test catches it.
A surviving mutant is a decision no test pins down. Run: python3 mutate.py"""
import pathlib
import shutil
import subprocess
import sys
import tempfile

src = pathlib.Path("parse.py").read_text()
tests = pathlib.Path("test_parse.py").read_text()

M = [
    ("multi threshold off (>=1)", "    if n > 1:", "    if n >= 1:"),
    ("recipients miscounted as 1", "    n = len(tos)", "    n = 1"),
    ("reset subject never checked", '    if not subj.startswith("Reset password instructions"):',
                                    "    if False:"),
    ("response/request confused", '    if not isinstance(entry, dict) or entry.get("type") != "response":',
                                  '    if not isinstance(entry, dict) or entry.get("type") != "request":'),
    ("crossproject keys wrong role", '        if role == "ci-loose":', '        if role == "ci-bound":'),
    ("replay ignores source", '        if role == "ci-bound" and remote != runner_ip:',
                              '        if role == "ci-bound" and remote == runner_ip:'),
    ("replay drops role guard", '        if role == "ci-bound" and remote != runner_ip:',
                                '        if role != "ci-bound" and remote != runner_ip:'),
    ("failure never detected", "        if (not auth) or rdata.get(\"error\"):",
                               "        if False:"),
    ("missing-auth not a failure", "        if (not auth) or rdata.get(\"error\"):",
                                   "        if rdata.get(\"error\"):"),
    ("denied secret read leaks", "        if err or rdata.get(\"error\"):",
                                 "        if False:"),
    ("secret read ignores operation", '    if path.startswith("secret/data/") and op == "read":',
                                       '    if path.startswith("secret/data/"):'),
    ("signin status wrong", "    if ctrl == \"SessionsController\" and act == \"create\" and status in (302, \"302\"):",
                            "    if ctrl == \"SessionsController\" and act == \"create\" and status in (200, \"200\"):"),
    ("signin controller typo", "    if ctrl == \"SessionsController\" and act == \"create\" and status in (302, \"302\"):",
                               "    if ctrl == \"SessionController\" and act == \"create\" and status in (302, \"302\"):"),
    ("admin filter inverted", "        if user and (not admins or user in admins):",
                              "        if user and (not admins or user not in admins):"),
    ("email change ignored", '    if ctrl and act == "update" and ("Email" in ctrl or ctrl == "ProfilesController"):',
                             '    if ctrl and act == "show" and ("Email" in ctrl or ctrl == "ProfilesController"):'),
    ("sani keeps spaces", "        elif ch.isspace():\n            continue", "        elif ch.isspace():\n            out.append(ch)"),
    ("sani can be empty", '    return ("".join(out))[:limit] or "-"', '    return ("".join(out))[:limit]'),
    ("sani never truncates", '    return ("".join(out))[:limit] or "-"', '    return ("".join(out)) or "-"'),
]

killed = survived = bad = 0
for name, a, b in M:
    if src.count(a) < 1:
        print("  NOT APPLICABLE:", name); bad += 1; continue
    d = tempfile.mkdtemp()
    pathlib.Path(d, "parse.py").write_text(src.replace(a, b, 1))
    pathlib.Path(d, "test_parse.py").write_text(tests)
    r = subprocess.run([sys.executable, "-m", "unittest", "test_parse"], cwd=d, capture_output=True, text=True)
    shutil.rmtree(d)
    if r.returncode == 0:
        survived += 1; print("  SURVIVED:", name)
    else:
        killed += 1
print(f"mutants={len(M)} killed={killed} survived={survived} not_applicable={bad}")
