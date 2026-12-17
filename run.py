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


# Only this fixed, untracked documentation link can appear below a scan.
OFFER = (
    "[CRA Org · Annex VII and BSI TR-03183-2 options]"
    "(https://github.com/jmbailey-bio/openaudit-cra/blob/main/PROCUREMENT.md)"
)


def suppress_offer():
    """Discard both keys before scanning. Free never validates a license."""
    supplied = bool(os.environ.pop("OPENAUDIT_LICENSE_KEY", ""))
    legacy = bool(os.environ.pop("POLAR_LICENSE_KEY", ""))
    quiet = any(os.getenv(name, "").strip().lower() == "true"
                for name in ("OPENAUDIT_QUIET", "OA_QUIET", "OA_PAID_CONTEXT"))
    return supplied or legacy or quiet


def append_summary(report, suppress):
    """Offer only on a completed assessment. Summary I/O cannot set the gate."""
    path = os.getenv("GITHUB_STEP_SUMMARY")
    if not path:
        return
    try:
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(path, flags, 0o600), "ab") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid():
                raise OSError
            data = (report.rstrip("\n") + "\n").encode("utf-8")
            remaining = (1 << 20) - info.st_size
            if len(data) > remaining:
                raise OSError
            note = ("\n" + OFFER + "\n").encode("utf-8")
            if not suppress and len(data) + len(note) <= remaining:
                data += note
            stream.write(data)
    except (OSError, UnicodeError):
        print("::warning::Step summary unavailable. Check the scan outputs.")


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


def inventory_scan(name, suppress):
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
    lines = ["### Inventory gap profile", ""]
    lines.extend(f"* {rule} · {total} findings" for rule, total in spec["counts"].items())
    lines.extend(["", f"CISA fields present {score}/17 (separate). "
                     "Review completeness and applicability manually."])
    append_summary("\n".join(lines), suppress)
    for key, value in (("sarif", path), ("inventory",run/"inventory.json"), ("cisa-observed",score),
                       ("grade", "F" if count else "A"), ("gate",spec["gate"]), ("findings",count),
                       ("blocking",count), ("eligible","false"), ("suppress","true")):
        output(key, value)


def scan():
    require(Path(os.environ['GITHUB_WORKSPACE']).resolve() == Path.cwd())
    require(os.environ['GITHUB_ACTIONS'] == 'true')
    if os.environ['GITHUB_EVENT_NAME'] == 'pull_request_target':
        raise ValueError('Unsupported event')
    suppress = suppress_offer()
    require('OA_REPORT_TOKEN' not in os.environ)
    if os.getenv("OA_SBOM_FILE"):
        return inventory_scan(os.environ["OA_SBOM_FILE"], suppress)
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
    # Ask for findings only so the CLI pricing note cannot duplicate this footer.
    append_summary(result.markdown(licensed=True), suppress)
    for key,value in (('sarif',report), ('result_dir',run.name), ('grade',result.grade),
                      ('gate','fail' if result.blocked() else 'pass'),
                      ('findings',len(result.rows)), ('blocking',result.blocked()),
                      ('eligible',str(Pull.checked(os.environ) is not None).lower()),
                      ('suppress',str(suppress).lower())):
        output(key,value)


def comment():
    suppress = suppress_offer()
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
        result = write_one(pull, section, suppress or os.environ['OA_SUPPRESS'] == 'true',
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
