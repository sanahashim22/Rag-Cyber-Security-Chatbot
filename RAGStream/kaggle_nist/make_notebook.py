"""Writes kaggle_nist/nist_foundation_sec.ipynb (run: python kaggle_nist/make_notebook.py).

Same pipeline as kaggle_iso/: Foundation-Sec-8B-Instruct maps every IDS rule, one by one, to NIST CSF 2.0
Subcategories. It reads the SAME rule files already uploaded for ISO (iso_rules_<PART>.json - only their
"rules" list is used) and writes nist_mapped_<PART>.json, so ISO and NIST outputs never mix.
The 106 Subcategories come from RAGStream/nist_csf_subcategories.json and are written into the notebook.
"""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
SUBCATS = json.loads((HERE.parent / "nist_csf_subcategories.json").read_text(encoding="utf-8"))["subcategories"]
# the rule-based safety net, shared with post_fix.py (its imports are already in the notebook)
RULES_SRC = (HERE / "nist_rules.py").read_text(encoding="utf-8").split("import re\n", 1)[1].strip()

MD = """# NIST CSF 2.0 mapping of IDS rules with Foundation-Sec-8B-Instruct

**Setup (once):**
1. *Settings → Accelerator → **GPU T4 x2*** (the 16 GB model is split over both GPUs).
2. *Settings → Internet → **On*** (downloads the model from Hugging Face - public, no token).
3. *Add Input → Your Datasets →* the **same dataset you made for ISO** (the files from `RAGStream/kaggle_iso/upload/`:
   `iso_rules_top.json`, `iso_rules_extra.json`, `iso_rules_chunk01.json` …). Nothing new to upload -
   only the rules in those files are used; the 106 NIST CSF Subcategories are inside this notebook.

**Each run:** set `PART` in the first cell (`'top'`, `'extra'`, `'chunk01'` … `'chunk20'`) →
**Save Version → Save & Run All (Commit)**. It runs on Kaggle's servers, so your PC can be switched off.

**Saving:** after every batch of `BATCH` rules → `/kaggle/working/nist_mapped_<PART>.json`.
If a run stops early: *Add Input → Your Work → this notebook* (its last output) and run the same `PART`
again - it skips the rules already in that file and continues.

**Result:** the version's *Output* tab → download `nist_mapped_<PART>.json` (and `nist_raw_<PART>.json`) →
put them in `RAGStream/kaggle_nist/results/`."""

CELLS = [
    ("code", """# ======== change for each run ========
PART = 'top'        # 'top' = most-alerting rules first, then 'extra', 'chunk01', 'chunk02', ... 'chunk20'
BATCH = 10          # rules per batch; the file is saved after every batch
USE_VLLM = True     # fast engine; if its install/start fails: set False, Run -> Factory reset, run again
# =====================================
if USE_VLLM:
    !pip -q install vllm
else:
    !pip -q install accelerate
!nvidia-smi --query-gpu=name,memory.total --format=csv"""),
    ("code", """import glob, json, os, re, time
# the rule files are the ones uploaded for ISO: iso_rules_<PART>.json (only "rules" is used here)
paths = [p for p in glob.glob(f'/kaggle/input/**/iso_rules_{PART}.json', recursive=True)]
assert paths, f'iso_rules_{PART}.json not found - add the ISO rules dataset (files from kaggle_iso/upload/); PART is e.g. chunk07, not 07'
RULES = json.load(open(paths[0], encoding='utf-8'))['rules']
SUBCATS = """ + json.dumps(SUBCATS, indent=1, ensure_ascii=False) + """
OUT = f'/kaggle/working/nist_mapped_{PART}.json'

# resume: anything already saved here, or in an earlier run's output added as input
done = {}
for p in glob.glob(f'/kaggle/input/**/nist_mapped_{PART}.json', recursive=True) + [OUT]:
    if os.path.exists(p):
        prev = json.load(open(p, encoding='utf-8'))
        done.update(prev)
        print(f'resuming: {len(prev)} rules already in {p}')
print(f'{PART}: {len(RULES)} rules, {len(SUBCATS)} NIST CSF subcategories, {len(done)} done  <- {paths[0]}')"""),
    ("code", """MODEL_ID = 'fdtn-ai/Foundation-Sec-8B-Instruct'
t0 = time.time()
if USE_VLLM:
    from vllm import LLM, SamplingParams
    # both T4s work together; the long shared prompt (106 subcategories + examples) is computed once and reused
    llm = LLM(model=MODEL_ID, dtype='half', tensor_parallel_size=2, enable_prefix_caching=True,
              max_model_len=6144, gpu_memory_utilization=0.90)
    SAMPLING = SamplingParams(temperature=0, max_tokens=260)
else:
    import torch
    from transformers import AutoTokenizer, AutoModelForCausalLM
    tok = AutoTokenizer.from_pretrained(MODEL_ID)
    tok.padding_side = 'left'
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    model = AutoModelForCausalLM.from_pretrained(MODEL_ID, torch_dtype=torch.float16, device_map='auto').eval()
print(f'model loaded in {time.time() - t0:.0f}s')"""),
    ("code", r'''SUBCAT_LINES = '\n'.join(f'{k} {v}' for k, v in SUBCATS.items())

# organisation-process outcomes a single network alert cannot show (kept out, like ISO's physical/people controls)
def org_only(sc):
    return (sc.startswith(('GV.', 'RS.', 'RC.', 'ID.IM-'))
            or sc in ('PR.AA-06', 'PR.AT-02', 'PR.DS-11', 'PR.IR-02', 'DE.CM-02', 'ID.AM-04', 'ID.AM-05',
                      'ID.RA-04', 'ID.RA-05', 'ID.RA-06', 'ID.RA-07', 'ID.RA-08', 'ID.RA-10'))

SYSTEM = f"""You are a cybersecurity compliance analyst. You map ONE IDS rule (Snort or Suricata) to NIST Cybersecurity Framework (CSF) 2.0 Subcategories.

All CSF 2.0 Subcategories (use only these IDs):
{SUBCAT_LINES}

Choose EVERY subcategory that an alert from this rule gives real evidence about - usually 2, sometimes 1 or 3:
- the subcategory for the threat itself: malware/unwanted software PR.PS-05, unpatched software/exploit PR.PS-02, insecure code (SQL injection, XSS) PR.PS-06, authentication/brute force PR.AA-03, credentials PR.AA-01, access rights PR.AA-05, weak/no encryption or data leaving PR.DS-02, stored data exposed PR.DS-01, insecure configuration PR.PS-01, phishing/social engineering PR.AT-01, DoS/flooding PR.IR-04, malware or suspicious user-agent PR.PS-05 (not PR.AA-01)
- plus the subcategory for how it got through or what it exposes: network not protected/filtered PR.IR-01, unknown or unapproved software/devices ID.AM-02/ID.AM-01, unexpected network flows ID.AM-03, vulnerable asset ID.RA-01, tampered software ID.RA-09
Use only 1 when only one really applies. Do not add DE.CM-01 (network monitoring) or DE.AE-02 to every rule - the IDS seeing the alert is not evidence about the organisation's outcome.
Never use Govern (GV), Respond (RS), Recover (RC), Improvement (ID.IM) or physical subcategories (PR.AA-06, PR.IR-02, DE.CM-02) - a single network alert shows nothing about them.
Traffic from a blocklisted / known-compromised IP (ET COMPROMISED, DROP, CINS, DShield) = PR.IR-01 0.5: it reached the network, it does not prove a local infection.

Give "NA" for:
- packet decoder, TCP stream and protocol-normalisation anomalies (bad header lengths, TCP window/timestamp/reset problems, truncated or oversized HTTP fields, out-of-order TLS hellos, QUIC decrypt failures)
- ordinary network housekeeping (broadcast, multicast/IGMP, ICMP unreachable/time exceeded, certificate observed from a normal CA, OS connectivity checks)
- helper rules that only set a flag and never alert (rule text contains "noalert"), and file-type identification rules
- encrypted FTP/Telnet session notices

Score each chosen subcategory by what the alert shows about that outcome:
1    = outcome achieved: normal/informational traffic, or the traffic was blocked/dropped
0.5  = outcome partly achieved: an attempt or weakness reached the network but no damage is shown - port/host scans, exploit/overflow/injection/DoS attempts, brute-force attempts, insecure protocol, exposed service, policy-violating app, adware/PUP (even its CnC check-in), "possible ..." detections, JA3 / threat-hunting hints, a phishing landing page or "possible phishing" with no sign data was sent, an exploit seen inbound (unless the message says it succeeded), a malware download with no sign it ran
0    = outcome not achieved: the alert itself proves the attack worked or a host is compromised - malware CnC/C2 traffic, check-in, beacon, malware user-agent, second/third-stage download by an infected host, successful phish, data exfiltration
An "attempt" only shows it was tried: 0.5, never 0.
"NA" = the rule relates to no subcategory - then "subcategory" is null

Answer with JSON only, nothing else. Each reason at most 8 words:
{{"subcategories": [{{"subcategory": "PR.PS-05", "score": 0, "reason": "..."}}, {{"subcategory": "PR.IR-01", "score": 0.5, "reason": "..."}}]}}"""

def rule_text(r):
    lines = [f"Rule: {r['key']}", f"Message: {r.get('msg') or '(no message)'}"]
    for k, label in (('category', 'Category'), ('classtype', 'Classtype'), ('severity', 'Severity'),
                     ('explanation', 'Explanation'), ('builtin_module', 'Snort built-in module'),
                     ('rule_text', 'Rule text')):
        if r.get(k):
            lines.append(f'{label}: {r[k]}')
    return '\n'.join(lines)

def S(sub, score, reason):
    return {'subcategory': sub, 'score': score, 'reason': reason}

# worked examples (each answer reviewed by hand; same rules as the ISO notebook, scored with the corrected policy)
EXAMPLES = [
    ({'key': 'snort:122:3', 'msg': '(port_scan) TCP portsweep', 'builtin_module': 'port_scan'},
     [S('PR.IR-01', 0.5, 'Port scan reached hosts; not blocked')]),
    ({'key': 'suricata:1:2009208', 'msg': 'ET MALWARE Possible Downadup/Conficker-C P2P encrypted traffic UDP Ping Packet', 'category': 'ET MALWARE', 'classtype': 'trojan-activity', 'severity': 'Major'},
     [S('PR.PS-05', 0, 'Conficker traffic from an infected host'), S('PR.PS-02', 0.5, 'Host likely missing MS08-067 patch')]),
    ({'key': 'suricata:1:2031491', 'msg': 'ET INFO TLSv1.0 Used in Session', 'category': 'ET INFO', 'classtype': 'misc-activity', 'severity': 'Informational'},
     [S('PR.DS-02', 0.5, 'Outdated TLS 1.0 protects data in transit')]),
    ({'key': 'suricata:1:2210054', 'msg': 'SURICATA STREAM excessive retransmissions', 'category': 'SURICATA', 'classtype': 'protocol-command-decode'},
     [S(None, 'NA', 'TCP stream anomaly; no security meaning')]),
    ({'key': 'suricata:1:2006445', 'msg': 'ET WEB_SERVER Possible SQL Injection Attempt SELECT FROM in HTTP URI', 'category': 'ET WEB_SERVER', 'classtype': 'web-application-attack', 'severity': 'Major'},
     [S('PR.PS-06', 0.5, 'SQL injection reached the web app'), S('PR.IR-01', 0.5, 'Attack traffic reached the web server')]),
    ({'key': 'suricata:1:2036701', 'msg': 'ET PHISHING Successful Microsoft Credential Phish 2022-05-26', 'category': 'ET PHISHING', 'classtype': 'social-engineering', 'severity': 'Critical'},
     [S('PR.AT-01', 0, 'User submitted credentials to phishing page'), S('PR.AA-01', 0, 'Account password now exposed')]),
    ({'key': 'suricata:1:2522001', 'msg': 'ET TOR Known Tor Relay/Router (Not Exit) Node Traffic group 2', 'category': 'ET TOR', 'classtype': 'misc-attack', 'severity': 'Informational'},
     [S('PR.IR-01', 0.5, 'Tor traffic not blocked'), S('PR.PS-05', 0.5, 'Unapproved anonymiser software in use')]),
    ({'key': 'suricata:1:2045911', 'msg': 'ET INFO Observed DNS over HTTPS Domain in TLS SNI (adguard .agadez .net)', 'category': 'ET INFO', 'classtype': 'misc-activity', 'severity': 'Informational'},
     [S('PR.IR-01', 0.5, 'DoH can bypass DNS filtering')]),
    ({'key': 'suricata:1:2002383', 'msg': 'ET SCAN Potential FTP Brute-Force attempt response', 'category': 'ET SCAN', 'classtype': 'unsuccessful-user', 'severity': 'Informational'},
     [S('PR.AA-03', 0.5, 'Brute-force login attempts reached FTP'), S('PR.IR-01', 0.5, 'FTP login exposed to the network')]),
    ({'key': 'snort:1:1859', 'msg': 'SERVER-WEBAPP Oracle JavaServer default password login attempt'},
     [S('PR.AA-01', 0.5, 'Default credentials may still exist'), S('PR.PS-01', 0.5, 'Default account left configured')]),
    ({'key': 'suricata:1:2009767', 'msg': 'ET SCAN Multiple NBTStat Query Responses to External Destination, Possible Automated Windows Network Enumeration', 'category': 'ET SCAN', 'classtype': 'attempted-recon', 'severity': 'Informational'},
     [S('PR.IR-01', 0.5, 'NetBIOS info sent to an outside host'), S('ID.AM-03', 0.5, 'Unexpected outbound NetBIOS flow')]),
    ({'key': 'snort:1:52134', 'msg': 'MALWARE-OTHER Win.Trojan.Agent variant download attempt', 'explanation': 'This event is generated when Win.Trojan.Agent is detected being downloaded on the network.'},
     [S('PR.PS-05', 0.5, 'Malware download seen, run not proven'), S('PR.IR-01', 0.5, 'Malicious file not filtered')]),
    ({'key': 'snort:1:23666', 'msg': 'FILE-IDENTIFY MP3 file magic detected'},
     [S(None, 'NA', 'File type identification only')]),
    ({'key': 'snort:116:4', 'msg': 'IPv4 options found with bad lengths', 'builtin_module': 'ipv4'},
     [S(None, 'NA', 'Packet decoder anomaly')]),
    ({'key': 'snort:129:6', 'msg': 'window size (after scaling) larger than policy allows', 'builtin_module': 'stream_tcp'},
     [S(None, 'NA', 'TCP stream anomaly')]),
    ({'key': 'suricata:1:2100408', 'msg': 'GPL ICMP Echo Reply', 'category': 'GPL ICMP', 'classtype': 'misc-activity', 'severity': 'Informational'},
     [S('PR.IR-01', 1, 'Normal ping reply')]),
    ({'key': 'snort:1:1751', 'msg': 'SERVER-OTHER cachefsd buffer overflow attempt', 'explanation': 'Buffer overflow in the fscache_setup function of cachefsd in Solaris 2.6, 7, and 8 allows local users to gain root privileges via a long mount argument.'},
     [S('PR.PS-02', 0.5, 'Overflow attempt reached unpatched service'), S('ID.RA-01', 0.5, 'Vulnerable service reachable on network')]),
    ({'key': 'snort:1:16368', 'msg': 'MALWARE-CNC Win.Trojan.Hydraq variant outbound connection', 'explanation': 'This event indicates the possible presence of the Worm or Virus named Hydraq/Aurora on the monitored network.'},
     [S('PR.PS-05', 0, 'Infected host contacting its C2 server'), S('PR.IR-01', 0.5, 'C2 traffic not blocked')]),
    ({'key': 'suricata:1:2029257', 'msg': 'ET INFO Observed Lets Encrypt Certificate for Suspicious TLD (.top)', 'category': 'ET INFO', 'classtype': 'bad-unknown', 'severity': 'Minor'},
     [S('PR.IR-01', 0.5, 'Suspicious-TLD site not filtered')]),
    ({'key': 'suricata:1:2011582', 'msg': 'ET INFO Vulnerable Java Version 1.6.x Detected', 'category': 'ET INFO', 'classtype': 'bad-unknown', 'severity': 'Informational'},
     [S('PR.PS-02', 0.5, 'Outdated Java version in use'), S('ID.AM-02', 0.5, 'Unmanaged old software on host')]),
    ({'key': 'suricata:1:2019404', 'msg': 'ET DOS Potential Tsunami SYN Flood Denial Of Service Attempt', 'category': 'ET DOS', 'classtype': 'attempted-dos', 'severity': 'Major'},
     [S('PR.IR-04', 0.5, 'Flood attempt reached the network'), S('PR.IR-01', 0.5, 'Flood traffic not filtered')]),
    ({'key': 'suricata:1:2008643', 'msg': 'ET USER_AGENTS Suspicious User-Agent Detected (Downloader1.2)', 'category': 'ET USER_AGENTS', 'classtype': 'trojan-activity', 'severity': 'Major'},
     [S('PR.PS-05', 0.5, 'Suspicious downloader user-agent; malware possible'), S('PR.IR-01', 0.5, 'Suspicious traffic not blocked')]),
    ({'key': 'suricata:1:2024704', 'msg': 'ET PHISHING Apple Phishing Landing M2 Sep 14 2017', 'category': 'ET PHISHING', 'classtype': 'social-engineering', 'severity': 'Minor'},
     [S('PR.AT-01', 0.5, 'Phishing page reached; no data sent shown'), S('PR.AA-01', 0.5, 'Credentials at risk; theft not proven')]),
    ({'key': 'suricata:1:2030336', 'msg': 'ET EXPLOIT VMware Spring Cloud Directory Traversal (CVE-2020-5405)', 'category': 'ET EXPLOIT', 'classtype': 'attempted-admin', 'severity': 'Major'},
     [S('PR.PS-02', 0.5, 'Exploit attempt against possibly unpatched server'), S('PR.IR-01', 0.5, 'Exploit traffic reached the server')]),
    ({'key': 'suricata:1:2500038', 'msg': 'ET COMPROMISED Known Compromised or Hostile Host Traffic group 20', 'classtype': 'misc-attack'},
     [S('PR.IR-01', 0.5, 'Traffic from known-bad host not blocked')]),
]

def messages(rule, retry_note=None):
    msgs = [{'role': 'system', 'content': SYSTEM}]
    for r, ans in EXAMPLES:
        msgs += [{'role': 'user', 'content': rule_text(r)}, {'role': 'assistant', 'content': json.dumps({'subcategories': ans})}]
    msgs.append({'role': 'user', 'content': rule_text(rule) + (f'\n\n{retry_note}' if retry_note else '')})
    return msgs

def parse(text, final=False):
    """final=True (the retry): an answer with only Govern/Respond/Recover/physical outcomes becomes NA."""
    m = re.search(r'\{.*\}', text, re.S)
    if not m:
        return None
    try:
        obj = json.loads(m.group(0))
    except Exception:
        return None
    items = obj.get('subcategories', obj.get('controls', []))
    if not isinstance(items, list):
        return None
    out, seen, dropped = [], set(), False
    for c in items:
        if not isinstance(c, dict):
            return None
        sub, s = c.get('subcategory', c.get('control')), c.get('score')
        if isinstance(s, str) and s.strip().upper() in ('NA', 'N/A'):
            s, sub = 'NA', None
        else:
            try:
                s = float(s)
            except Exception:
                return None
            if s not in (0, 0.5, 1) or sub not in SUBCATS:
                return None
            s = 0.5 if s == 0.5 else int(s)
        if sub and org_only(sub):
            dropped = True
            continue  # organisation-process outcome: not something a network alert shows
        if sub in seen:
            continue
        seen.add(sub)
        out.append({'subcategory': sub, 'score': s, 'reason': str(c.get('reason', ''))[:120]})
    if any(c['score'] == 'NA' for c in out) and len(out) > 1:   # NA plus real ones: keep the real ones
        out = [c for c in out if c['score'] != 'NA']
    if not out and dropped and final:   # only org-level outcomes picked twice: nothing a network alert shows
        return [{'subcategory': None, 'score': 'NA', 'reason': 'No network-related outcome for this alert'}]
    return out or None   # keep every subcategory the model gives - no limit

__NIST_RULES__

def ask_batch(rules, retry_note=None):
    convs = [messages(r, retry_note) for r in rules]
    if USE_VLLM:
        return [o.outputs[0].text for o in llm.chat(convs, SAMPLING, use_tqdm=False)]
    texts = [tok.apply_chat_template(c, add_generation_prompt=True, tokenize=False) for c in convs]
    enc = tok(texts, return_tensors='pt', padding=True, add_special_tokens=False).to(model.device)
    with torch.no_grad():
        gen = model.generate(**enc, max_new_tokens=260, do_sample=False, pad_token_id=tok.pad_token_id)
    return tok.batch_decode(gen[:, enc['input_ids'].shape[1]:], skip_special_tokens=True)

print(SYSTEM[:600], '...')'''),
    ("code", """RETRY = 'Your answer must be ONLY the JSON object, using subcategory IDs from the list (not Govern, Respond or Recover) and scores 0, 0.5, 1 or "NA".'
RAW = f'/kaggle/working/nist_raw_{PART}.json'
raw_log = json.load(open(RAW, encoding='utf-8')) if os.path.exists(RAW) else {}
failed = []

def save_json(obj, path):  # write to a temp file, then swap: a stop mid-write never breaks the saved file
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(obj, f, ensure_ascii=False)
    os.replace(tmp, path)

todo = [r for r in RULES if r['key'] not in done]
print(f'{len(done)} already done, {len(todo)} to go, batches of {BATCH}')
t0 = time.time()
for b in range(0, len(todo), BATCH):
    batch = todo[b:b + BATCH]
    answers = ask_batch(batch)
    bad = []
    for r, text in zip(batch, answers):
        raw_log[r['key']] = text
        res = parse(text)
        if res is None:
            bad.append(r)
        else:
            done[r['key']] = guard(r, res)[0]
    if bad:  # one retry for answers that weren't valid JSON / used unknown or org-only IDs
        for r, text in zip(bad, ask_batch(bad, RETRY)):
            raw_log[r['key']] = text
            res = parse(text, final=True)
            if res is None:
                failed.append(r['key'])
            else:
                done[r['key']] = guard(r, res)[0]
    save_json(done, OUT)
    save_json(raw_log, RAW)
    n = b + len(batch)
    el = time.time() - t0
    if n % (BATCH * 10) == 0 or n == len(todo):
        left = (len(todo) - n) * el / n
        print(f'{n}/{len(todo)}  {el / 60:.1f} min  ({el / n:.2f}s per rule, ~{left / 60:.0f} min left)  saved {len(done)}')

el = time.time() - t0
per = el / max(1, len(todo))
print(f'\\nDONE {PART}: {len(todo)} rules in {el / 60:.1f} min = {per:.2f}s per rule; failed: {len(failed)} {failed[:20]}')
print(f'A 6000-rule part at this speed: {6000 * per / 3600:.1f} h')"""),
    ("code", """import pandas as pd
from collections import Counter
pd.set_option('display.max_colwidth', 80)
print('subcategories per rule:', dict(Counter(len(v) for v in done.values())))
print('scores:', dict(Counter(str(c['score']) for v in done.values() for c in v)))
print('most used:', Counter(c['subcategory'] for v in done.values() for c in v).most_common(15))
rows = []
for r in RULES[:200]:
    for c in done.get(r['key'], [{'subcategory': '-', 'score': 'FAILED', 'reason': raw_log.get(r['key'], '')[:80]}]):
        rows.append({'rule': r['key'], 'message': (r.get('msg') or '')[:70], 'subcategory': c['subcategory'], 'score': c['score'], 'reason': c['reason']})
pd.DataFrame(rows)"""),
]


def cell(kind, src):
    c = {"cell_type": kind, "metadata": {}, "source": src.splitlines(keepends=True)}
    if kind == "code":
        c.update(execution_count=None, outputs=[])
    return c


nb = {
    "cells": [cell("markdown", MD)] + [cell(k, s.replace("__NIST_RULES__", RULES_SRC)) for k, s in CELLS],
    "metadata": {"kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
                 "language_info": {"name": "python"},
                 "kaggle": {"accelerator": "nvidiaTeslaT4", "isInternetEnabled": True}},
    "nbformat": 4, "nbformat_minor": 5,
}
out = HERE / "nist_foundation_sec.ipynb"
out.write_text(json.dumps(nb, indent=1, ensure_ascii=False), encoding="utf-8")
print("wrote", out)
