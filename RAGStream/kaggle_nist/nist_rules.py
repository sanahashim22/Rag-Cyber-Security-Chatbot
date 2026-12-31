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
# malware delivered to a host (download, exploit-kit JAR, executable disguised as an image...): no sign it ran
_DELIVERY = re.compile(r'\bdownload(?!er|ing)|\bdeliver|executable sent|\bdropper\b', re.I)
# ...unless the words show the malware is already running on the host
_RUNNING = re.compile(r'downloader|downloading|secondary|(second|2nd|third|3rd)[ -]?stage|stage ?2|site ?list|config'
                      r'|MALWARE-CNC|\bCNC\b|\bC&C\b|\bC2\b|check-?in|beacon|exfil|successful'
                      r'|instruction|command|module|plugin|infection|infected|controller|\bbot\b|update', re.I)
# a webshell answering / being driven on the server = the server is already compromised (an upload attempt is not)
_WEBSHELL = re.compile(r'web ?shell', re.I)
# ET writes domains as "name .tld" inside brackets: words there ("download .site .club") are not rule words
_DOMAIN_PAREN = re.compile(r'\([^)]*\s\.[^)]*\)')
# phishing page reached / possible phishing: the user has not been shown to give anything away
_PHISH_PAGE = re.compile(r'phish', re.I)
_PHISH_SOFT = re.compile(r'landing|possible|suspicious|DNS Query|DNS Lookup|TLS SNI|HTTP HOST|Domain|Redirect', re.I)
_PHISH_DONE = re.compile(r'succ?ess|\bPOST\b|submit|exfil|\bCnC\b|\bC2\b|\bC&C\b|Netwire', re.I)   # ET sometimes writes "Sucessful"
# the alert itself shows a live session with an attacker's C2 server / an attacker shell
_C2_SESSION = re.compile(r'(Havoc|Sliver).*Certificate Observed|Shell Prompt Outbound', re.I)
# exploit seen on the wire, unless the words show it worked or left something behind
_EXPLOIT_CATS = ('ET EXPLOIT', 'ET WEB_SPECIFIC_APPS')
_EXPLOIT_DONE = re.compile(r'success|web ?shell|backdoor|\bCNC\b|\bC&C\b|\bC2\b|beacon|check-?in', re.I)
# exploit-kit / skimmer / TDS site looked up or visited: a hacked site was reached, infection not shown
_EK_VISIT = re.compile(r'Domain|DNS|TLS SNI|Skimmer|TDS|Landing|Redirect', re.I)
_EK_DONE = re.compile(r'\bCnC\b|\bC2\b|\bC&C\b|check-?in|beacon|payload|succ?ess|exfil', re.I)
# fingerprint / threat-hunting rules: hints, not proof
_HINT_CATS = ('ET JA3', 'ET HUNTING')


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
    webshell = bool(_WEBSHELL.search(msg)) and not re.search(r'upload|attempt|possible|potential|suspicious', low)
    cat = str(rule.get('category') or '') or ' '.join(msg.split()[:2])
    plain = _DOMAIN_PAREN.sub('', msg)
    delivery = (bool(_DELIVERY.search(plain)) or (msg.startswith('ET EXPLOIT_KIT') and re.search(r'\bjar\b', low))) \
        and not _RUNNING.search(msg) and not webshell   # a webshell on the server is already a compromise
    phish_page = bool(_PHISH_PAGE.search(msg)) and bool(_PHISH_SOFT.search(msg)) and not _PHISH_DONE.search(msg)
    cat = cat.split()[0] + ' ' + cat.split()[1] if len(cat.split()) > 1 else cat   # exact: 'ET EXPLOIT' is not 'ET EXPLOIT_KIT'
    exploit = cat in _EXPLOIT_CATS and not _EXPLOIT_DONE.search(msg)
    hint = cat in _HINT_CATS and 'success' not in low and not webshell
    adware = cat == 'ET ADWARE_PUP'
    ek_visit = cat == 'ET EXPLOIT_KIT' and bool(_EK_VISIT.search(msg)) and not _EK_DONE.search(msg)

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
        if c['score'] == 0 and delivery:
            c['score'] = 0.5
            if c['subcategory'] == 'PR.PS-05':
                c['reason'] = 'Malware delivered; run not proven'
            changed.append('delivered malware 0 -> 0.5')
        if c['score'] == 0 and ((attempt and not said) or (c['subcategory'] in VULN and not said and not webshell)):
            c['score'] = 0.5
            if c['subcategory'] == 'PR.PS-05' and 'download' in low:
                c['reason'] = 'Malware download seen; run not proven'
            changed.append(f"{c['subcategory']} attempt/exploit 0 -> 0.5")
        if c['score'] == 0 and phish_page:
            c['score'] = 0.5
            c['reason'] = {'PR.AT-01': 'Phishing page reached; no data sent shown',
                           'PR.AA-01': 'Credentials at risk; theft not proven'}.get(c['subcategory'], c['reason'])
            changed.append('phishing page 0 -> 0.5')
        if c['score'] == 0 and exploit:
            c['score'] = 0.5
            changed.append('exploit attempt 0 -> 0.5')
        if c['score'] == 0 and ek_visit:
            c['score'] = 0.5
            if c['subcategory'] == 'PR.PS-05':
                c['reason'] = 'Hacked/exploit-kit site reached; infection not shown'
            changed.append('exploit-kit site visit 0 -> 0.5')
        if c['score'] == 0 and hint:
            c['score'] = 0.5
            changed.append('JA3/hunting hint 0 -> 0.5')
        if c['score'] == 0 and adware:
            c['score'] = 0.5
            if c['subcategory'] == 'PR.PS-05':
                c['reason'] = 'Adware/PUP running; not a compromise'
            changed.append('adware 0 -> 0.5')
        if c['score'] == 0 and msg.startswith(_BAD_IP_LIST):
            c['score'] = 0.5
            c['reason'] = 'Traffic from known-bad host not blocked'
            changed.append('bad-IP list 0 -> 0.5')
        if c['score'] == 1 and msg.startswith(_POLICY_APP):
            c['score'] = 0.5
            c['reason'] = 'Policy-violating app traffic not blocked'
            changed.append('chat/P2P/games 1 -> 0.5')
    if _C2_SESSION.search(msg) and res and not any(c['score'] == 0 for c in res):
        scored = [c for c in res if c['score'] != 'NA']
        if scored:
            c = next((x for x in scored if x['subcategory'] == 'PR.PS-05'), scored[0])
            c['score'] = 0
            c['reason'] = 'Live session with attacker C2/shell'
            changed.append('C2 session 0.5 -> 0')
    if webshell and res and not any(c['score'] == 0 for c in res):
        scored = [c for c in res if c['score'] != 'NA']
        if scored:
            c = next((x for x in scored if x['subcategory'] == 'PR.PS-06'), scored[0])
            c['score'] = 0
            c['reason'] = 'Webshell active on server: server compromised'
            changed.append('webshell 0.5 -> 0')
    return res, changed
