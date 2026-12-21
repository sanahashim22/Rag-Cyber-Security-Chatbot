"""Writes kaggle_iso/iso_foundation_sec.ipynb (run: python kaggle_iso/make_notebook.py)."""
import json
from pathlib import Path

MD = """# ISO/IEC 27001:2022 mapping of IDS rules with Foundation-Sec-8B-Instruct

**Setup (once):**
1. *Settings → Accelerator → **GPU T4 x2*** (the 16 GB model is split over both GPUs; a single P100 is too small for it in fp16).
2. *Settings → Internet → **On*** (to download the model from Hugging Face - public, no token needed).
3. *Add Input → Upload* → upload **`iso_rules_input.json`** (made on your PC by `python kaggle_iso/export_rules.py ...`).
4. **Run all.**

**Result:** `/kaggle/working/mapped.json` → *Output* panel → download → put it in `RAGStream/kaggle_iso/` on your PC.
It's saved every 25 rules, so a stopped run continues where it left off (re-run all)."""

CELLS = [
    ("code", """# Kaggle's preinstalled transformers/accelerate are recent enough - no upgrade
# (upgrading pulls newer huggingface-hub/pillow and prints harmless conflict warnings)
!pip -q install accelerate
!nvidia-smi --query-gpu=name,memory.total --format=csv"""),
    ("code", """import glob, json, os, re, time
paths = glob.glob('/kaggle/input/**/iso_rules_input.json', recursive=True)
assert paths, 'Upload iso_rules_input.json first: Add Input -> Upload'
data = json.load(open(paths[0], encoding='utf-8'))
CONTROLS, RULES = data['controls'], data['rules']
print(len(RULES), 'rules,', len(CONTROLS), 'controls  <-', paths[0])"""),
    ("code", """import torch
from transformers import AutoTokenizer, AutoModelForCausalLM
MODEL_ID = 'fdtn-ai/Foundation-Sec-8B-Instruct'
t0 = time.time()
tok = AutoTokenizer.from_pretrained(MODEL_ID)
model = AutoModelForCausalLM.from_pretrained(MODEL_ID, torch_dtype=torch.float16, device_map='auto')
model.eval()
print(f'model loaded in {time.time() - t0:.0f}s on', {str(p.device) for p in model.parameters()})"""),
    ("code", r'''CONTROL_LINES = '\n'.join(f'{k} {v}' for k, v in CONTROLS.items())

SYSTEM = f"""You are a cybersecurity compliance analyst. You map ONE IDS rule (Snort or Suricata) to ISO/IEC 27001:2022 Annex A controls.

Allowed controls (use only these IDs):
{CONTROL_LINES}

Pick 1 to 3 controls that an alert from THIS rule gives real evidence about. Most controls (HR, physical, supplier, policy) rarely apply. Do not add A.8.16 to every rule.

Score each chosen control by what the alert shows:
1    = only an attempt, scan, probe or normal/informational traffic; nothing got through
0.5  = a weakness or bad practice is visible (insecure protocol, exposed service, exploit reached a service with unknown result, policy-violating app), but no damage is shown
0    = the attack worked or the host is compromised/infected (malware C2 check-in, successful phish, data exfiltration)
"NA" = the rule relates to no control (pure protocol/decoder anomaly, file-type identification) - then "control" is null
A malware DOWNLOAD attempt is 0.5 (not proven installed).

Answer with JSON only, nothing else:
{{"controls": [{{"control": "A.8.7", "score": 0, "reason": "at most 10 words"}}]}}"""

def rule_text(r):
    lines = [f"Rule: {r['key']}", f"Message: {r['msg']}"]
    for k, label in (('category', 'Category'), ('classtype', 'Classtype'), ('severity', 'Severity'),
                     ('explanation', 'Explanation'), ('builtin_module', 'Snort built-in module')):
        if r.get(k):
            lines.append(f'{label}: {r[k]}')
    return '\n'.join(lines)

# a few worked examples (from the hand-mapped rules, not the ones being tested)
EXAMPLES = [
    ({'key': 'snort:122:3', 'msg': '(port_scan) TCP portsweep', 'builtin_module': 'port_scan'},
     {'controls': [{'control': 'A.8.20', 'score': 1, 'reason': 'Port scan attempt only'}]}),
    ({'key': 'suricata:1:2009208', 'msg': 'ET MALWARE Possible Downadup/Conficker-C P2P encrypted traffic UDP Ping Packet', 'category': 'ET MALWARE', 'classtype': 'trojan-activity', 'severity': 'Major'},
     {'controls': [{'control': 'A.8.7', 'score': 0, 'reason': 'Conficker malware traffic from host'}]}),
    ({'key': 'suricata:1:2031491', 'msg': 'ET INFO TLSv1.0 Used in Session', 'category': 'ET INFO', 'classtype': 'misc-activity', 'severity': 'Informational'},
     {'controls': [{'control': 'A.8.24', 'score': 0.5, 'reason': 'Outdated TLS 1.0 in use'}]}),
    ({'key': 'suricata:1:2210054', 'msg': 'SURICATA STREAM excessive retransmissions', 'category': 'SURICATA', 'classtype': 'protocol-command-decode'},
     {'controls': [{'control': None, 'score': 'NA', 'reason': 'TCP stream anomaly; no security meaning'}]}),
]

def messages(rule, retry_note=None):
    msgs = [{'role': 'system', 'content': SYSTEM}]
    for r, ans in EXAMPLES:
        msgs += [{'role': 'user', 'content': rule_text(r)}, {'role': 'assistant', 'content': json.dumps(ans)}]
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
    out = []
    for c in obj.get('controls', []):
        ctrl, s = c.get('control'), c.get('score')
        if isinstance(s, str) and s.strip().upper() in ('NA', 'N/A'):
            s, ctrl = 'NA', None
        else:
            try:
                s = float(s)
            except Exception:
                return None
            if s not in (0, 0.5, 1):
                return None
            s = 0.5 if s == 0.5 else int(s)
            if ctrl not in CONTROLS:
                return None
        out.append({'control': ctrl, 'score': s, 'reason': str(c.get('reason', ''))[:120]})
    return out[:3] or None

@torch.no_grad()
def ask(rule, retry_note=None):
    # return_dict=True: same result on old and new transformers versions
    enc = tok.apply_chat_template(messages(rule, retry_note), add_generation_prompt=True,
                                  return_tensors='pt', return_dict=True).to(model.device)
    gen = model.generate(**enc, max_new_tokens=160, do_sample=False, pad_token_id=tok.eos_token_id)
    return tok.decode(gen[0, enc['input_ids'].shape[1]:], skip_special_tokens=True)

print(SYSTEM[:600], '...')'''),
    ("code", """OUT = '/kaggle/working/mapped.json'
done = json.load(open(OUT)) if os.path.exists(OUT) else {}
raw_log, failed = {}, []
todo = [r for r in RULES if r['key'] not in done]
print(f'{len(done)} already done, {len(todo)} to go')

t0 = time.time()
for i, r in enumerate(todo, 1):
    text = ask(r)
    res = parse(text)
    if res is None:  # one retry, telling it what was wrong
        text = ask(r, 'Your answer must be ONLY the JSON object, using control IDs from the allowed list and scores 0, 0.5, 1 or "NA".')
        res = parse(text)
    raw_log[r['key']] = text
    if res is None:
        failed.append(r['key'])
    else:
        done[r['key']] = res
    if i % 25 == 0 or i == len(todo):
        json.dump(done, open(OUT, 'w'), ensure_ascii=False)
        el = time.time() - t0
        print(f'{i}/{len(todo)}  {el:.0f}s  ({el / i:.1f}s per rule)')

el = time.time() - t0
per = el / max(1, len(todo))
print(f'\\nDONE {len(todo)} rules in {el:.0f}s = {per:.1f}s per rule; failed to parse: {len(failed)} {failed}')
print(f'All 117,668 rules one-by-one at this speed: {117668 * per / 3600:.1f} hours (batched generation will be much faster)')
json.dump(raw_log, open('/kaggle/working/raw_answers.json', 'w'), ensure_ascii=False, indent=1)"""),
    ("code", """import pandas as pd
pd.set_option('display.max_colwidth', 90)
rows = []
for r in RULES:
    for c in done.get(r['key'], [{'control': '-', 'score': 'FAILED', 'reason': raw_log.get(r['key'], '')[:80]}]):
        rows.append({'rule': r['key'], 'message': r['msg'][:70], 'control': c['control'], 'score': c['score'], 'reason': c['reason']})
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
