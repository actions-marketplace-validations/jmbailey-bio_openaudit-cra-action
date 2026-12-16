"""One optional GitHub.com reporter for two bounded review sections.

Use only a separately trusted, serialized reporter. No Git commands, issue
searches, artifact evaluation, retries on writes or credentials in scanner code.
"""
from __future__ import annotations
import base64
import http.client
import os
import re
from dataclasses import dataclass
from types import MappingProxyType
from .safety import encoded, strict, public_label, require, safe_rel
from .verdict import PRODUCTS, PRICES, RANK, DIGESTS, LABELS, label_for

MARKER = '<!-- openaudit:combined-review:v1 -->'
SUFFIX = '<!-- openaudit-data '
BOT = (41898282, 'github-actions[bot]', 'Bot')
HEAD = re.compile('[0-9a-f]{40}')
SLUG = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9-]{0,38}/[a-zA-Z0-9_.-]{1,100}')
LIMIT = 50_000


# Generic summaries have no checkout destination. Only the opted-in, trusted
# PR adapter selects this fixed plan table. No input or environment URL is used.
REVIEWED_CHECKOUTS = {}
PR_PLAN_IDS = MappingProxyType({
    'cra': 'polar_cl_ajxNWYzEpIPcYomB51D1FEVIvabTAEQ4g5BzX3ZhXfZ',
    'agentgate': 'polar_cl_TwgxExWeZNLFZ9chMu1hiOgME3IND6GoME5UT090j64',
    'bundle': 'polar_cl_IxMkJCKE524l0WB5lJBamOTet1mrnH6x8GteN3Ylenf',
})
ATTRIBUTION = '?utm_source=gh_action&utm_medium=pr_comment'


def footer_link(choice, *, use_plans=False):
    require(type(use_plans) is bool)
    require(choice in ('cra', 'agentgate', 'bundle'))
    if use_plans:
        selected = 'https://buy.polar.sh/' + PR_PLAN_IDS[choice]
    else:
        selected = REVIEWED_CHECKOUTS.get(choice)
    if selected is None:
        return ''
    # This release accepts only the reviewed one-segment Polar link format.
    # Reject sessions, user info, redirects, discount codes, query strings,
    # customer details and unexpected hostnames rather than normalizing them.
    require(type(selected) is str and
            re.fullmatch(r'https://buy\.polar\.sh/polar_cl_[a-zA-Z0-9_-]{16,128}', selected))
    return ' · [View plan](' + selected + ATTRIBUTION + ')'


def trace(it):
    name = PRODUCTS[it['tool']]
    lines = [f"**{name}** · {it['files']} files reviewed · {it['blocking']} blocking"]
    if it['tool']=='cra':
        lines.append('KEV matches require a person to check applicability and exploitation. A match alone cannot determine an Article 14 reporting deadline.')
    else:
        lines.append('High and critical findings block at confidence 0.5 or greater. Lower-confidence examples stay visible for review.')
    if not it['rules']:
        lines.append('No supported rule matched.')
    for code,total in sorted(it['rules'].items()):
        lines.append(f'- `{code}` · {total}')
    if it['top']:
        lines.extend(['','Decisions for the findings above, in display order'])
    for number,(_,_,severity,code,kev,fix,active) in enumerate(it['top'],1):
        if it['tool']=='cra':
            rule_hit=kev or code in DIGESTS
            explanation=('KEV match' if kev else 'no KEV match')
            explanation+=', '+('fix listed' if fix else 'fix status unknown')
            if code in DIGESTS:
                explanation=LABELS[code]
        else:
            rule_hit=severity in RANK[:2] and active
            explanation=severity+', '+('confidence at least 0.5' if active else 'confidence below 0.5')
            if code in LABELS:
                explanation=label_for(code,severity)+', '+explanation
        outcome='blocks this check' if rule_hit else 'advisory only'
        lines.append(f'{number}. `{code}` · {explanation} → {outcome}')
    return lines


def summary(result):
    top = []
    for r in sorted(result.rows, key=lambda x:x.key())[:3]:
        top.append([public_label(r.package if result.tool == 'cra' else r.location), r.line,
                    r.severity, r.rule, r.kev, r.fix, r.confidence >= .5])
    return {**({'pin_checks':result.checked_pins} if result.tool=='cra' else {}),
            'tool':result.tool, 'grade':result.grade, 'files':result.files, 'count':len(result.rows),
            'blocking':result.blocked(), 'top':top, 'both':result.both, 'rules':result.counts()['rules']}


def checked(item):
    require(type(item) is dict)
    fields={'tool','grade','files','count','blocking','top','both','rules'}
    if item.get('tool')=='cra' and 'pin_checks' in item:
        require(type(item['pin_checks']) is int and 0 <= item['pin_checks'] <= 500000)
        fields.add('pin_checks')
    require(set(item)==fields)
    require(item['tool'] in PRODUCTS and item['grade'] in ('A', 'B', 'C', 'D', 'F'))
    require(type(item['both']) is bool and all(type(item[k]) is int for k in ('files','blocking','count')))
    require(1 <= item['files'] <= 512 and 0 <= item['blocking'] <= item['count'] <= LIMIT)
    require(type(item['top']) is list and len(item['top']) == min(3,item['count']))
    cra = item['tool'] == 'cra'
    counts=item['rules']
    require(type(counts) is dict and len(counts)<=64)
    for rule,n in counts.items():
        require(type(n) is int and 0<n<=LIMIT and type(rule) is str)
        require(rule in ('CRA-KEV','CRA-ADVISORY',*DIGESTS) if cra else re.fullmatch(r'AG-[0-9]{3}',rule))
    require(sum(counts.values())==item['count'])
    if cra:
        changed=sum(counts.get(code,0) for code in DIGESTS)
        require(changed <= item.get('pin_checks',0))
        require(counts.get('CRA-KEV',0)+changed==item['blocking'])
    remaining=counts.copy()
    seen = 0
    for row in item['top']:
        require(type(row) is list and len(row) == 7)
        label, line, severity, rule, kev, fix, active = row
        require(public_label(label) == label and label and type(line) is int and 1 <= line < 2**31)
        require(severity in RANK and all(type(v) is bool for v in (kev, fix, active)))
        require(remaining.get(rule,0)>0)
        remaining[rule]-=1
        if cra:
            require(active and kev==(rule=='CRA-KEV'))
            if rule in DIGESTS:
                require(severity=='high' and not fix)
            seen += int(kev or rule in DIGESTS)
        else:
            require(not kev and not fix and re.fullmatch(r'AG-[0-9]{3}', rule))
            seen += int(active and severity in RANK[:2])
    require(seen == min(item['blocking'],3))
    if cra and item['blocking']:
        require(item['grade'] == 'F')
    return item


def body(head, items, licensed, *, use_plans=False):
    require(type(use_plans) is bool)
    require(type(licensed) is bool and HEAD.fullmatch(head) and 1 <= len(items) <= 2)
    values = sorted([checked(it) for it in items], key=lambda x:x['tool'])
    require(len({it['tool'] for it in values}) == len(values))
    lines = [MARKER, f'**OpenAudit** · `{head[:12]}`']
    for it in values:
        name = PRODUCTS[it['tool']]
        cra = it['tool'] == 'cra'
        hits=it['rules'].get('CRA-KEV',0)
        gate = ('Digest and KEV' if it.get('pin_checks') else 'KEV') if cra else 'High/Critical'
        verdict = 'FAIL' if it['blocking'] else 'PASS'
        tally = f"{hits} CISA KEV" if cra else f"{it['blocking']} blocking"
        lines.extend(['', f"**{name} · Grade {it['grade']}** · {gate} gate {verdict} · "+
                      f"{tally} · {it['count']} {name} findings"])
        for label,line,rank,rule,kev,fix,active in it['top']:
            details = (('KEV' if kev else 'no KEV match') + (' · fix listed' if fix else ' · fix unknown')
                       if cra else rule + ('' if active else ' · below gate confidence'))
            if rule in LABELS:
                details=rule+' · '+label_for(rule,rank)
            loc = label if cra else label+':'+str(line)
            lines.append(f'- `{loc}` · {rank} · {details}')
        if it['count'] > 5000:
            lines.append('Showing the top 5,000 in SARIF. The gate includes every finding.')
        if cra:
            if it.get('pin_checks'):
                lines.append(f"Digest comparisons · {it['pin_checks']} checked · {it['blocking']-hits} changed or missing")
            else:
                lines.append('Component digests not checked. Supply an independent baseline.')
            review = 'review KEV matches' if hits else 'no KEV match in this input'
            lines.append('Article 14 triage · '+review+'. Reporting status requires human review.')
    lines.extend(['','<details>','<summary>Rule traces and gate criteria</summary>'])
    for it in values:
        lines.append('')
        lines.extend(trace(it))
    lines.extend(['','</details>'])
    if not licensed:
        both = len(values) == 2 or any(it['both'] for it in values)
        price = ' • '.join(PRICES[it['tool']] for it in values)
        offer = '$149/mo Cloud Bundle' + (' covers both Team editions' if both else '')
        suffix=footer_link('bundle' if both else values[0]['tool'], use_plans=use_plans)
        lines.extend(['', price+' | '+offer+' → Add `POLAR_LICENSE_KEY` only in trusted private CI.'+suffix])
    capsule = base64.b64encode(encoded([head,values,licensed])).decode()
    lines.extend(['', SUFFIX+capsule+' -->'])
    text='\n'.join(lines)
    require(len(text)<=16_000)
    return text


def _decode(text, use_plans):
    require(text.startswith(MARKER+'\n') and len(text) <= 16_000)
    tag = text.rsplit('\n',1)[-1]
    require(tag.startswith(SUFFIX) and tag.endswith(' -->'))
    head, items, enabled = strict(base64.b64decode(tag[len(SUFFIX):-4],validate=True))
    # Allow an exact previous unlinked bot summary to migrate once. Never
    # accept a different host, link, price, query, scope or altered capsule.
    require(type(use_plans) is bool)
    current = body(head, items, enabled, use_plans=use_plans)
    require(text == current or (use_plans and text == body(head, items, enabled)))
    return head, items, enabled


def unpack(text, *, use_plans=False):
    head, items, _ = _decode(text, use_plans)
    return head, items


@dataclass(frozen=True)
class Pull:
    repo: str
    number: int
    head: str

    @classmethod
    def checked(cls, env):
        if not (env.get('GITHUB_EVENT_NAME') == 'pull_request'
                and env.get('GITHUB_SERVER_URL') == 'https://github.com'
                and env.get('GITHUB_API_URL') == 'https://api.github.com'
                and env.get('OA_FORK') == 'false'
                and env.get('GITHUB_ACTOR') and not env['GITHUB_ACTOR'].endswith('[bot]')
                and env.get('GITHUB_REPOSITORY') == env.get('OA_HEAD_REPO')):
            return None
        name = env.get('GITHUB_REPOSITORY','')
        number = env.get('OA_PR','')
        commit = env.get('OA_HEAD','')
        require(SLUG.fullmatch(name) and name.split('/')[1] not in ('.','..'))
        require(re.fullmatch('[1-9][0-9]{0,9}', number) and HEAD.fullmatch(commit))
        return cls(name,int(number),commit)


def write_one(pull, section, licensed, request, *, use_plans=False):
    """No write if the current PR or the full inventory cannot be established."""
    if pull is None:
        return 'local-only'
    require(type(licensed) is bool and type(use_plans) is bool)
    checked(section)
    number = pull.number
    base = '/repos/'+pull.repo
    issue = base+'/issues/'+str(number)+'/comments'
    def fresh():
        p = request('GET',base+'/pulls/'+str(number))
        return (type(p) is dict and p['state']=='open' and p['number']==number and
                p['base']['repo']['full_name']==pull.repo and p['head']['repo']['full_name']==pull.repo
                and p['head']['repo']['fork'] is False and p['head']['sha']==pull.head
                and not p['user']['login'].endswith('[bot]'))
    if not fresh():
        return 'stale-or-untrusted'
    mine = []
    visited = set()
    for page in range(1,51):
        listing = request('GET',issue+'?per_page=100&page='+str(page))
        require(type(listing) is list and len(listing) <= 100)
        for post in listing:
            actor = post['user']
            idx = post['id']
            require(type(idx) is int and idx > 0 and idx not in visited)
            visited.add(idx)
            if (actor['id'],actor['login'],actor['type']) == BOT and post.get('body','').startswith(MARKER):
                mine.append(post)
        if len(listing)<100:
            break
    else:
        raise ValueError('Incomplete comment inventory')
    require(len(mine) <= 1)
    replacement = [section]
    if mine:
        old_head, previous, suppressed = _decode(mine[0]['body'], use_plans)
        if old_head == pull.head:
            # A second product must never re-enable upsells for a paid head.
            licensed = licensed or suppressed
            replacement.extend(p for p in previous if p['tool'] != section['tool'])
    payload = body(pull.head, replacement, licensed, use_plans=use_plans)
    if mine and mine[0]['body'] == payload:
        return 'unchanged'
    if not fresh():
        return 'stale-or-untrusted'
    method = 'PATCH' if mine else 'POST'
    target = base+'/issues/comments/'+str(mine[0]['id']) if mine else issue
    result = request(method, target, {'body':payload})
    u = result['user']
    require((u['id'],u['login'],u['type']) == BOT and result['body'] == payload and type(result['id']) is int
            and result['id'] > 0 and (not mine or result['id'] == mine[0]['id']))
    return 'updated' if mine else 'created'


class GitHub:
    def __init__(self, pull, token):
        require(type(token) is str and token.isascii() and token.isprintable() and 12 <= len(token) <= 512)
        self._token = token
        self._prefix = '/repos/'+pull.repo+'/'
        self._pull = pull

    def __call__(self, method, path, data=None):
        n = str(self._pull.number)
        require(path.startswith(self._prefix))
        route = path[len(self._prefix):]
        if method == 'GET':
            require(data is None and (route == 'pulls/'+n or
                    re.fullmatch('issues/'+n+r'/comments\?per_page=100&page=[0-9]{1,2}',route)))
        else:
            require((method == 'POST' and route == 'issues/'+n+'/comments') or
                    (method == 'PATCH' and re.fullmatch(r'issues/comments/[1-9][0-9]*',route)))
            require(type(data) is dict and set(data)=={'body'})
            unpack(data['body'])
        con = http.client.HTTPSConnection('api.github.com', timeout=8)
        try:
            con.request(method,path,body=None if data is None else encoded(data),headers={
                'Authorization':'Bearer '+self._token, 'Accept':'application/vnd.github+json',
                'Content-Type':'application/json','User-Agent':'OpenAudit-Free-PR'})
            res = con.getresponse()
            if res.status in (401,403,404):
                raise PermissionError('Review permission unavailable')
            require(res.status == (201 if method=='POST' else 200))
            raw = res.read(8_388_609)
            require(len(raw) <= 8_388_608)
            return strict(raw)
        finally:
            con.close()
