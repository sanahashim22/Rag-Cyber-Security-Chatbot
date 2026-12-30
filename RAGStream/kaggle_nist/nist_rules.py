"""Rule-based safety net for the Foundation-Sec NIST answers.

Used in two places so they never drift apart:
  - make_notebook.py pastes this file into the Kaggle notebook (applied to every answer as it is saved)
  - post_fix.py applies it to result files already downloaded
Each rule follows the NIST prompt's own scoring policy (1 normal/blocked, 0.5 attempt/weakness, 0 proven compromise).
"""
import re

# the rule's own words show infection / success (the classtype label alone is not enough: Snort tags many
# plain "download attempt" rules trojan-activity)
_PROVEN = re.compile(r'MALWARE-CNC|\bCNC\b|\bC&C\b|\bC2\b|check-?in|beacon|successful|exfil|ET MALWARE|ET TROJAN|ET PHISHING', re.I)
# vulnerability / coding outcomes: an exploit seen on the wire does not prove it worked
VULN = {'PR.PS-02', 'PR.PS-06', 'ID.RA-01'}
# traffic from a listed bad / hostile IP: reached us, does not prove we are infected
_BAD_IP_LIST = ('ET COMPROMISED', 'ET DROP', 'ET CINS', 'ET DSHIELD', 'ET TOR')
# chat / P2P / games: policy-violating apps, never "normal"
_POLICY_APP = ('ET CHAT', 'ET P2P', 'ET GAMES')


def guard(rule, res):
    """Returns (res, list of what changed). res is changed in place."""
    changed = []
    if 'noalert' in (rule.get('rule_text') or ''):
        if any(c['score'] != 'NA' for c in res):
            changed.append('helper rule -> NA')
        return [{'subcategory': None, 'score': 'NA', 'reason': 'Helper rule; sets a flag, never alerts'}], changed
    msg = rule.get('msg') or ''  # a few rules have no message
    said = bool(_PROVEN.search(msg + ' ' + str(rule.get('category') or '')))
    attempt = 'attempt' in msg.lower()
    low = msg.lower()

    # user-agent rules: about malware / unwanted software on the host (PR.PS-05), not credentials (PR.AA-01)
    if 'user-agent' in low or 'user agent' in low:
        has_ps05 = any(c['subcategory'] == 'PR.PS-05' for c in res)
        out = []
        for c in res:
            if c['subcategory'] == 'PR.AA-01':
                changed.append('user-agent PR.AA-01 -> PR.PS-05')
                if has_ps05:
                    continue
                c = {**c, 'subcategory': 'PR.PS-05'}
                has_ps05 = True
            out.append(c)
        res[:] = out
        if 'suspicious' in low or 'possible' in low:   # "suspicious/possible" only: not proven malware
            for c in res:
                if c['score'] == 0:
                    c['score'] = 0.5
                    changed.append('suspicious user-agent 0 -> 0.5')

    for c in res:
        if c['score'] == 0 and ((attempt and not said) or (c['subcategory'] in VULN and not said)):
            c['score'] = 0.5
            if c['subcategory'] == 'PR.PS-05' and 'download' in low:
                c['reason'] = 'Malware download seen; run not proven'
            changed.append(f"{c['subcategory']} attempt/exploit 0 -> 0.5")
        if c['score'] == 0 and msg.startswith(_BAD_IP_LIST):
            c['score'] = 0.5
            c['reason'] = 'Traffic from known-bad host not blocked'
            changed.append('bad-IP list 0 -> 0.5')
        if c['score'] == 1 and msg.startswith(_POLICY_APP):
            c['score'] = 0.5
            c['reason'] = 'Policy-violating app traffic not blocked'
            changed.append('chat/P2P/games 1 -> 0.5')
    return res, changed
