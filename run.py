"""Composite adapter. Always run with python3 -IBS, from the trusted Action."""
import os
import stat
import sys
import tempfile
from pathlib import Path

SOURCE = Path(__file__).resolve().parent
sys.path.insert(0, str(SOURCE))
from oa_cra import scanner, NAME
from oa_cra.comment import Pull, GitHub, checked, write_one, summary
from oa_cra.safety import encoded, strict, read_at, require


def output(key, value):
    value = str(value)
    require(value.isprintable() and len(value) < 4096 and '\n' not in value and '\r' not in value)
    with open(os.environ['GITHUB_OUTPUT'],'a',encoding='utf-8') as out:
        out.write(key+'='+value+'\n')


def at_runner():
    root = Path(os.environ['RUNNER_TEMP'])
    require(root.is_absolute() and root.resolve()==root and root.is_dir() and
            not root.is_relative_to(Path.cwd()) and root != Path('/'))
    return root


def inventory_scan(name):
    # Local-only CI path. Never request a feed, comment, token or upload.
    from oa_cra import bsi, inventory
    data = bsi.assess(inventory.load(name))
    spec, score = data["bsi"], data["cisa_2026"]["observed"]
    count = sum(spec["counts"].values())
    run = Path(tempfile.mkdtemp(dir=at_runner(), prefix="oa-inventory-"))
    path = run/"assessment.sarif"
    with path.open("xb") as f:
        f.write(bsi.sarif(data, name))
    with (run/"inventory.json").open("xb") as f:
        f.write(encoded(data))
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write("### Inventory gap profile\n\n")
            for rule, total in spec["counts"].items():
                f.write(f"* {rule} · {total} findings\n")
            f.write(f"\nCISA fields present {score}/17 (separate). ")
            f.write("Review completeness and applicability manually.\n")
    for key, value in (("sarif", path), ("inventory",run/"inventory.json"), ("cisa-observed",score),
                       ("grade", "F" if count else "A"), ("gate",spec["gate"]), ("findings",count),
                       ("blocking",count), ("eligible","false"), ("suppress","true")):
        output(key, value)


def scan():
    require(Path(os.environ['GITHUB_WORKSPACE']).resolve() == Path.cwd())
    require(os.environ['GITHUB_ACTIONS'] == 'true')
    if os.environ['GITHUB_EVENT_NAME'] == 'pull_request_target':
        raise ValueError('Unsupported event')
    licensed = bool(os.environ.pop('POLAR_LICENSE_KEY','')) or os.getenv('OA_PAID_CONTEXT') == 'true'
    require('OA_REPORT_TOKEN' not in os.environ)
    if os.getenv("OA_SBOM_FILE"):
        return inventory_scan(os.environ["OA_SBOM_FILE"])
    from oa_cra.public_snapshot import hosted_scan
    result = hosted_scan(scanner)
    projection = checked(summary(result))
    run = Path(tempfile.mkdtemp(dir=at_runner(), prefix='oa-'+NAME+'-'))
    report = run/'assessment.sarif'
    with report.open('xb') as f:
        f.write(result.sarif())
    info = {'section': projection, 'head': os.getenv('OA_HEAD',''), 'repo':os.environ['GITHUB_REPOSITORY'],
            'pr': os.getenv('OA_PR',''), 'run': os.environ['GITHUB_RUN_ID'], 'attempt':os.environ['GITHUB_RUN_ATTEMPT']}
    with (run/'section.json').open('xb') as f:
        f.write(encoded(info))
    if os.getenv('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'],'a', encoding='utf-8') as f:
            f.write(result.markdown(licensed=licensed)+'\n')
    for key,value in (('sarif',report), ('result_dir',run.name), ('grade',result.grade),
                      ('gate','fail' if result.blocked() else 'pass'),
                      ('findings',len(result.rows)), ('blocking',result.blocked()),
                      ('eligible',str(Pull.checked(os.environ) is not None).lower()),
                      ('suppress',str(licensed).lower())):
        output(key,value)


def comment():
    pull = Pull.checked(os.environ)
    token = os.environ.pop('OA_REPORT_TOKEN','')
    if pull is None or not token:
        print('Local review only. No eligible pull or token.')
        return
    name = os.environ['OA_RESULT']
    require(name.startswith('oa-'+NAME+'-') and len(name) < 100 and name.isascii() and '/' not in name)
    fd = os.open(at_runner()/name,os.O_NOFOLLOW|os.O_DIRECTORY|os.O_RDONLY)
    try:
        st = os.fstat(fd)
        require(st.st_uid == os.getuid() and stat.S_IMODE(st.st_mode) == 0o700)
        packet = strict(read_at(fd,'section.json',10_000))
    finally:
        os.close(fd)
    section = checked(packet.pop('section'))
    require(section['tool']==NAME and packet == {'head':pull.head, 'repo':pull.repo, 'pr':str(pull.number),
            'run':os.environ['GITHUB_RUN_ID'], 'attempt':os.environ['GITHUB_RUN_ATTEMPT']})
    try:
        require(os.environ['OA_SUPPRESS'] in ('true', 'false'))
        result = write_one(pull, section, os.environ['OA_SUPPRESS'] == 'true',
                           GitHub(pull, token), use_plans=True)
        print('PR feedback '+result)
    except PermissionError:
        print('::warning::PR feedback unavailable. Review the local summary.')


def main():
    try:
        require(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode)
        require(sys.version_info >= (3,11) and os.environ.get('GITHUB_ACTIONS') == 'true')
        if sys.argv[1:] == ['scan']:
            scan()
        elif sys.argv[1:] == ['comment']:
            comment()
        else:
            raise ValueError('Unknown phase')
    except Exception:
        print('::error::OpenAudit incomplete. Check evidence, supported inputs, permissions and trusted runner. Never retry a write blindly.')
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
