"""Writes kaggle_iso/iso_foundation_sec.ipynb (run: python kaggle_iso/make_notebook.py)."""
import json
from pathlib import Path

MD = """# ISO/IEC 27001:2022 mapping of IDS rules with Foundation-Sec-8B-Instruct

**Setup (once):**
1. *Settings → Accelerator → **GPU T4 x2*** (the 16 GB model is split over both GPUs).
2. *Settings → Internet → **On*** (downloads the model from Hugging Face - public, no token).
3. *Add Input → Upload → New dataset* → upload **all** files from `RAGStream/kaggle_iso/upload/`
   (`iso_rules_top.json`, `iso_rules_extra.json`, `iso_rules_chunk01.json` …).

**Each run:** set `PART` in the first cell (`'top'`, then `'chunk01'`, `'chunk02'` …) →
**Save Version → Save & Run All (Commit)**. It runs on Kaggle's servers, so your PC can be switched off.

**Saving:** after every batch of `BATCH` rules → `/kaggle/working/mapped_<PART>.json`.
If a run stops early: *Add Input → Your Work → this notebook* (its last output) and run the same `PART`
again - it skips the rules already in that file and continues.

**Result:** the version's *Output* tab → download `mapped_<PART>.json` → put it in `RAGStream/kaggle_iso/results/`."""

CELLS = [
    ("code", """# ======== change for each run ========
PART = 'top'        # 'top' = most-alerting rules first, then 'extra', 'chunk01', 'chunk02', ...
BATCH = 10          # rules per batch; the file is saved after every batch
USE_VLLM = True     # fast engine; if its install/start fails: set False, Run -> Factory reset, run again
# =====================================
if USE_VLLM:
    !pip -q install vllm
else:
    !pip -q install accelerate
!nvidia-smi --query-gpu=name,memory.total --format=csv"""),
    ("code", """import glob, json, os, re, time
paths = [p for p in glob.glob(f'/kaggle/input/**/iso_rules_{PART}.json', recursive=True)]
assert paths, f'iso_rules_{PART}.json not found - add the dataset with the files from kaggle_iso/upload/'
data = json.load(open(paths[0], encoding='utf-8'))
CONTROLS, RULES = data['controls'], data['rules']
OUT = f'/kaggle/working/mapped_{PART}.json'

# resume: anything already saved here, or in an earlier run's output added as input
done = {}
for p in glob.glob(f'/kaggle/input/**/mapped_{PART}.json', recursive=True) + [OUT]:
    if os.path.exists(p):
        prev = json.load(open(p, encoding='utf-8'))
        done.update(prev)
        print(f'resuming: {len(prev)} rules already in {p}')
print(f'{PART}: {len(RULES)} rules, {len(CONTROLS)} controls, {len(done)} done  <- {paths[0]}')"""),
    ("code", """MODEL_ID = 'fdtn-ai/Foundation-Sec-8B-Instruct'
t0 = time.time()
if USE_VLLM:
    from vllm import LLM, SamplingParams
    # both T4s work together; the long shared prompt (93 controls + examples) is computed once and reused
    llm = LLM(model=MODEL_ID, dtype='half', tensor_parallel_size=2, enable_prefix_caching=True,
              max_model_len=4096, gpu_memory_utilization=0.90)
    SAMPLING = SamplingParams(temperature=0, max_tokens=220)
else:
    import torch
    from transformers import AutoTokenizer, AutoModelForCausalLM
    tok = AutoTokenizer.from_pretrained(MODEL_ID)
    tok.padding_side = 'left'
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    model = AutoModelForCausalLM.from_pretrained(MODEL_ID, torch_dtype=torch.float16, device_map='auto').eval()
print(f'model loaded in {time.time() - t0:.0f}s')"""),
    ("code", r'''CONTROL_LINES = '\n'.join(f'{k} {v}' for k, v in CONTROLS.items())

SYSTEM = f"""You are a cybersecurity compliance analyst. You map ONE IDS rule (Snort or Suricata) to ISO/IEC 27001:2022 Annex A controls.

Allowed controls (use only these IDs):
{CONTROL_LINES}

Choose EVERY control that an alert from this rule gives real evidence about - usually 2, sometimes 1 or 3:
- the control for the threat itself (malware A.8.7, vulnerability/exploit A.8.8, authentication A.8.5, cryptography A.8.24, secure coding A.8.28 ...)
- plus the control for how it got through or what it exposes (network security A.8.20, web/DNS filtering A.8.23, data leakage A.8.12, configuration A.8.9, credentials A.5.17, awareness A.6.3, acceptable use A.5.10 ...)
Use only 1 control when only one really applies. Do not add A.8.16 (monitoring) to every rule.
Never use physical controls (A.7.x) or people controls (A.6.x) for network alerts - except A.6.3 for phishing / social engineering.

Give "NA" for:
- packet decoder, TCP stream and protocol-normalisation anomalies (bad header lengths, TCP window/timestamp/reset problems, truncated or oversized HTTP fields, out-of-order TLS hellos, QUIC decrypt failures)
- ordinary network housekeeping (broadcast, multicast/IGMP, ICMP unreachable/time exceeded, certificate observed from a normal CA, OS connectivity checks)
ICMP ping/echo, ARP requests, port/host scans and service discovery = A.8.20 with score 1.

Score each chosen control by what the alert shows:
1    = only an attempt, scan, probe or normal/informational traffic; nothing got through
0.5  = a weakness or bad practice is visible (insecure protocol, exposed service, exploit reached a service with unknown result, policy-violating app), but no damage is shown
0    = the alert itself proves the attack worked or a host is infected (malware C2/CnC traffic, check-in, successful phish, data exfiltration)
An exploit, overflow, injection or DoS "attempt" only shows it was tried: 0.5 (1 if clearly harmless) - never 0.
"NA" = the rule relates to no control (pure protocol/decoder anomaly, file-type identification) - then "control" is null
A malware DOWNLOAD attempt is 0.5 (not proven installed).

Answer with JSON only, nothing else. Each reason at most 8 words:
{{"controls": [{{"control": "A.8.7", "score": 0, "reason": "..."}}, {{"control": "A.8.23", "score": 0.5, "reason": "..."}}]}}"""

def rule_text(r):
    lines = [f"Rule: {r['key']}", f"Message: {r.get('msg') or '(no message)'}"]
    for k, label in (('category', 'Category'), ('classtype', 'Classtype'), ('severity', 'Severity'),
                     ('explanation', 'Explanation'), ('builtin_module', 'Snort built-in module'),
                     ('rule_text', 'Rule text')):
        if r.get(k):
            lines.append(f'{label}: {r[k]}')
    return '\n'.join(lines)

def C(control, score, reason):
    return {'control': control, 'score': score, 'reason': reason}

# worked examples (each answer reviewed by hand)
EXAMPLES = [
    ({'key': 'snort:122:3', 'msg': '(port_scan) TCP portsweep', 'builtin_module': 'port_scan'},
     [C('A.8.20', 1, 'Port scan attempt only')]),
    ({'key': 'suricata:1:2009208', 'msg': 'ET MALWARE Possible Downadup/Conficker-C P2P encrypted traffic UDP Ping Packet', 'category': 'ET MALWARE', 'classtype': 'trojan-activity', 'severity': 'Major'},
     [C('A.8.7', 0, 'Conficker traffic from an infected host'), C('A.8.8', 0.5, 'Host likely missing MS08-067 patch')]),
    ({'key': 'suricata:1:2031491', 'msg': 'ET INFO TLSv1.0 Used in Session', 'category': 'ET INFO', 'classtype': 'misc-activity', 'severity': 'Informational'},
     [C('A.8.24', 0.5, 'Outdated TLS 1.0 in use')]),
    ({'key': 'suricata:1:2210054', 'msg': 'SURICATA STREAM excessive retransmissions', 'category': 'SURICATA', 'classtype': 'protocol-command-decode'},
     [C(None, 'NA', 'TCP stream anomaly; no security meaning')]),
    ({'key': 'suricata:1:2006445', 'msg': 'ET WEB_SERVER Possible SQL Injection Attempt SELECT FROM in HTTP URI', 'category': 'ET WEB_SERVER', 'classtype': 'web-application-attack', 'severity': 'Major'},
     [C('A.8.28', 0.5, 'SQL injection reached the web app'), C('A.8.8', 0.5, 'Web app may be vulnerable')]),
    ({'key': 'suricata:1:2036701', 'msg': 'ET PHISHING Successful Microsoft Credential Phish 2022-05-26', 'category': 'ET PHISHING', 'classtype': 'social-engineering', 'severity': 'Critical'},
     [C('A.6.3', 0, 'User submitted credentials to phishing page'), C('A.5.17', 0, 'Account password now exposed')]),
    ({'key': 'suricata:1:2522001', 'msg': 'ET TOR Known Tor Relay/Router (Not Exit) Node Traffic group 2', 'category': 'ET TOR', 'classtype': 'misc-attack', 'severity': 'Informational'},
     [C('A.8.23', 0.5, 'Tor traffic not blocked'), C('A.5.10', 0.5, 'Anonymiser use against acceptable use')]),
    ({'key': 'suricata:1:2045911', 'msg': 'ET INFO Observed DNS over HTTPS Domain in TLS SNI (adguard .agadez .net)', 'category': 'ET INFO', 'classtype': 'misc-activity', 'severity': 'Informational'},
     [C('A.8.23', 0.5, 'DoH can bypass DNS filtering')]),
    ({'key': 'suricata:1:2002383', 'msg': 'ET SCAN Potential FTP Brute-Force attempt response', 'category': 'ET SCAN', 'classtype': 'unsuccessful-user', 'severity': 'Informational'},
     [C('A.8.5', 1, 'Brute-force login attempt, not successful'), C('A.8.20', 0.5, 'FTP login exposed to the network')]),
    ({'key': 'snort:1:1859', 'msg': 'SERVER-WEBAPP Oracle JavaServer default password login attempt'},
     [C('A.8.5', 0.5, 'Default-password login attempted'), C('A.5.17', 0.5, 'Default credentials may still exist')]),
    ({'key': 'suricata:1:2009767', 'msg': 'ET SCAN Multiple NBTStat Query Responses to External Destination, Possible Automated Windows Network Enumeration', 'category': 'ET SCAN', 'classtype': 'attempted-recon', 'severity': 'Informational'},
     [C('A.8.20', 0.5, 'NetBIOS info sent to an outside host'), C('A.8.12', 0.5, 'Host and workgroup names leaked')]),
    ({'key': 'snort:1:52134', 'msg': 'MALWARE-OTHER Win.Trojan.Agent variant download attempt', 'explanation': 'This event is generated when Win.Trojan.Agent is detected being downloaded on the network.'},
     [C('A.8.7', 0.5, 'Malware download seen, install not proven'), C('A.8.23', 0.5, 'Malicious file not filtered')]),
    ({'key': 'snort:1:23666', 'msg': 'FILE-IDENTIFY MP3 file magic detected'},
     [C(None, 'NA', 'File type identification only')]),
    ({'key': 'snort:116:4', 'msg': 'IPv4 options found with bad lengths', 'builtin_module': 'ipv4'},
     [C(None, 'NA', 'Packet decoder anomaly')]),
    ({'key': 'snort:129:6', 'msg': 'window size (after scaling) larger than policy allows', 'builtin_module': 'stream_tcp'},
     [C(None, 'NA', 'TCP stream anomaly')]),
    ({'key': 'snort:137:1', 'msg': 'invalid client HELLO after server HELLO detected', 'builtin_module': 'ssl'},
     [C(None, 'NA', 'TLS handshake protocol anomaly')]),
    ({'key': 'suricata:1:2100408', 'msg': 'GPL ICMP Echo Reply', 'category': 'GPL ICMP', 'classtype': 'misc-activity', 'severity': 'Informational'},
     [C('A.8.20', 1, 'Normal ping reply')]),
    ({'key': 'snort:1:1751', 'msg': 'SERVER-OTHER cachefsd buffer overflow attempt', 'explanation': 'Buffer overflow in the fscache_setup function of cachefsd in Solaris 2.6, 7, and 8 allows local users to gain root privileges via a long mount argument.'},
     [C('A.8.8', 0.5, 'Overflow attempt reached the service'), C('A.8.20', 0.5, 'Vulnerable service reachable on network')]),
    ({'key': 'snort:1:16368', 'msg': 'MALWARE-CNC Win.Trojan.Hydraq variant outbound connection', 'explanation': 'This event indicates the possible presence of the Worm or Virus named Hydraq/Aurora on the monitored network.'},
     [C('A.8.7', 0, 'Infected host contacting its C2 server'), C('A.8.23', 0.5, 'C2 traffic not blocked')]),
    ({'key': 'suricata:1:2029257', 'msg': 'ET INFO Observed Lets Encrypt Certificate for Suspicious TLD (.top)', 'category': 'ET INFO', 'classtype': 'bad-unknown', 'severity': 'Minor'},
     [C('A.8.23', 0.5, 'Suspicious-TLD site not filtered')]),
]

def messages(rule, retry_note=None):
    msgs = [{'role': 'system', 'content': SYSTEM}]
    for r, ans in EXAMPLES:
        msgs += [{'role': 'user', 'content': rule_text(r)}, {'role': 'assistant', 'content': json.dumps({'controls': ans})}]
    msgs.append({'role': 'user', 'content': rule_text(rule) + (f'\n\n{retry_note}' if retry_note else '')})
    return msgs

def parse(text):
    m = re.search(r'\{.*\}', text, re.S)
    if not m:
        return None
    try:
        obj = json.loads(m.group(0))
    except Exception:
        return None
    out, seen = [], set()
    for c in obj.get('controls', []):
        ctrl, s = c.get('control'), c.get('score')
        if isinstance(s, str) and s.strip().upper() in ('NA', 'N/A'):
            s, ctrl = 'NA', None
        else:
            try:
                s = float(s)
            except Exception:
                return None
            if s not in (0, 0.5, 1) or ctrl not in CONTROLS:
                return None
            s = 0.5 if s == 0.5 else int(s)
        if ctrl and (ctrl.startswith('A.7.') or (ctrl.startswith('A.6.') and ctrl != 'A.6.3')):
            continue  # physical / people controls: not something a network alert shows
        if ctrl in seen:
            continue
        seen.add(ctrl)
        out.append({'control': ctrl, 'score': s, 'reason': str(c.get('reason', ''))[:120]})
    if any(c['score'] == 'NA' for c in out) and len(out) > 1:   # NA plus real controls: keep the real ones
        out = [c for c in out if c['score'] != 'NA']
    return out or None   # keep every control the model gives - no limit

_PROVEN = re.compile(r'MALWARE-CNC|\bCNC\b|\bC2\b|check-?in|beacon|successful|exfil|ET MALWARE|ET TROJAN|ET PHISHING', re.I)

def guard(rule, res):
    """'attempt' rules only show an attack was tried: a 0 becomes 0.5 unless the rule shows infection/success."""
    msg = rule.get('msg') or ''  # a few rules have no message
    text = msg + ' ' + str(rule.get('category') or '')
    if 'attempt' in msg.lower() and not _PROVEN.search(text) and rule.get('classtype') != 'trojan-activity':
        for c in res:
            if c['score'] == 0:
                c['score'] = 0.5
    return res

def ask_batch(rules, retry_note=None):
    convs = [messages(r, retry_note) for r in rules]
    if USE_VLLM:
        return [o.outputs[0].text for o in llm.chat(convs, SAMPLING, use_tqdm=False)]
    texts = [tok.apply_chat_template(c, add_generation_prompt=True, tokenize=False) for c in convs]
    enc = tok(texts, return_tensors='pt', padding=True, add_special_tokens=False).to(model.device)
    with torch.no_grad():
        gen = model.generate(**enc, max_new_tokens=220, do_sample=False, pad_token_id=tok.pad_token_id)
    return tok.batch_decode(gen[:, enc['input_ids'].shape[1]:], skip_special_tokens=True)

print(SYSTEM[:500], '...')'''),
    ("code", """RETRY = 'Your answer must be ONLY the JSON object, using control IDs from the allowed list and scores 0, 0.5, 1 or "NA".'
RAW = f'/kaggle/working/raw_{PART}.json'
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
            done[r['key']] = guard(r, res)
    if bad:  # one retry for answers that weren't valid JSON / used unknown IDs
        for r, text in zip(bad, ask_batch(bad, RETRY)):
            raw_log[r['key']] = text
            res = parse(text)
            if res is None:
                failed.append(r['key'])
            else:
                done[r['key']] = guard(r, res)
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
print('controls per rule:', dict(Counter(len(v) for v in done.values())))
print('scores:', dict(Counter(str(c['score']) for v in done.values() for c in v)))
rows = []
for r in RULES[:200]:
    for c in done.get(r['key'], [{'control': '-', 'score': 'FAILED', 'reason': raw_log.get(r['key'], '')[:80]}]):
        rows.append({'rule': r['key'], 'message': (r.get('msg') or '')[:70], 'control': c['control'], 'score': c['score'], 'reason': c['reason']})
pd.DataFrame(rows)"""),
]


def cell(kind, src):
    c = {"cell_type": kind, "metadata": {}, "source": src.splitlines(keepends=True)}
    if kind == "code":
        c.update(execution_count=None, outputs=[])
    return c


nb = {
    "cells": [cell("markdown", MD)] + [cell(k, s) for k, s in CELLS],
    "metadata": {"kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
                 "language_info": {"name": "python"},
                 "kaggle": {"accelerator": "nvidiaTeslaT4", "isInternetEnabled": True}},
    "nbformat": 4, "nbformat_minor": 5,
}
out = Path(__file__).resolve().parent / "iso_foundation_sec.ipynb"
out.write_text(json.dumps(nb, indent=1, ensure_ascii=False), encoding="utf-8")
print("wrote", out)
