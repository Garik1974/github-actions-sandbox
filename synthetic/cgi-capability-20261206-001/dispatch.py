"""One generic, synthetic CGI capability check. Python standard library only.

No product or database is loaded. A fresh network namespace encloses exactly
one installed CGI invocation. The worker drops root privilege before CGI.
Only a bounded synthetic JSON receipt is exported to the workflow log.
"""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone, timedelta
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).absolute().parent
ROOT = HERE.parents[1]
REQUEST_PATH = 'requests/cgi-capability-20261206-001.json'
INPUTS = {'dispatch.py', 'photo-capabilities.php', 'CGI-PROFILE.json'}
CLEAN_ENV = {'PATH':'/usr/bin:/bin', 'LANG':'C.UTF-8', 'LC_ALL':'C.UTF-8',
             'PYTHONDONTWRITEBYTECODE':'1'}
CGI = None


class Stop(RuntimeError):
    pass


def need(condition, reason):
    if not condition:
        raise Stop(reason)


def now():
    return datetime.now(timezone.utc).isoformat()


def msk(value):
    return datetime.fromisoformat(value).astimezone(timezone(timedelta(hours=3))).isoformat()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def safe_error(error):
    value = str(error)
    return value if re.fullmatch(r'[A-Z0-9_]{1,100}', value) else 'BOUNDED_DIAGNOSTIC_FAILURE'


def stop_signal(*_):
    raise Stop('OWNED_DIAGNOSTIC_TERMINATED')


def identity(path):
    st = path.lstat()
    return {'uid':st.st_uid, 'gid':st.st_gid, 'mode':oct(stat.S_IMODE(st.st_mode)),
            'dev':st.st_dev, 'ino':st.st_ino}


def no_links(path):
    need(path.is_absolute() and path.resolve(strict=True) == path, 'CANONICAL_PATH_REQUIRED')
    for item in [path, *path.parents]:
        need(not stat.S_ISLNK(item.lstat().st_mode), 'SYMLINK_COMPONENT_REJECTED')


def owned_dir(path, uid, expected=None):
    no_links(path)
    st = path.lstat()
    need(stat.S_ISDIR(st.st_mode) and st.st_uid == uid
         and stat.S_IMODE(st.st_mode) == 0o700, 'OWNED_PRIVATE_DIRECTORY_REQUIRED')
    if expected is not None:
        need(identity(path) == expected, 'OWNED_DIRECTORY_IDENTITY_CHANGED')


def installed_file(path, executable=False):
    need(path.exists(), 'INSTALLED_COMPONENT_MISSING')
    no_links(path)
    st = path.lstat()
    need(stat.S_ISREG(st.st_mode) and st.st_uid == 0
         and stat.S_IMODE(st.st_mode) & 0o022 == 0, 'INSTALLED_COMPONENT_OWNER_OR_MODE')
    for parent in path.parents:
        pst = parent.lstat()
        need(stat.S_ISDIR(pst.st_mode) and pst.st_uid == 0
             and stat.S_IMODE(pst.st_mode) & 0o022 == 0, 'INSTALLED_COMPONENT_PARENT')
    if executable:
        need(os.access(path, os.X_OK), 'INSTALLED_COMPONENT_NOT_EXECUTABLE')
    raw = path.read_bytes()
    need(len(raw) >= 64 and raw[:6] == b'\x7fELF\x02\x01'
         and struct.unpack_from('<H', raw, 18)[0] == 62, 'INSTALLED_COMPONENT_ELF_ABI')
    return {'path':str(path), 'bytes':len(raw), 'sha256':sha(raw),
            'uid':st.st_uid, 'mode':oct(stat.S_IMODE(st.st_mode)),
            'canonical':True, 'symlink_components':0, 'elf':'ELF64_LE_X86_64'}


def network_state():
    # proc/self/net is scoped to this process's fresh network namespace.
    # The inherited sysfs mount can still describe the outer namespace.
    names = sorted(line.split(':',1)[0].strip()
                   for line in Path('/proc/self/net/dev').read_text().splitlines()[2:] if ':' in line)
    v4 = [line.split() for line in Path('/proc/self/net/route').read_text().splitlines()[1:] if line.strip()]
    v6 = [line.split() for line in Path('/proc/self/net/ipv6_route').read_text().splitlines() if line.strip()]
    need(names == ['lo'] and not v4 and all(row[-1] == 'lo' for row in v6),
         'NON_ISOLATED_NETWORK_NAMESPACE')
    return {'interfaces':names, 'ipv4_route_count':len(v4), 'ipv6_nonloopback_route_count':0,
            'outside_route_available':False}


def namespace_members(ns):
    members = []
    for path in Path('/proc').iterdir():
        if not path.name.isdigit() or int(path.name) == os.getpid():
            continue
        try:
            if os.readlink(path/'ns/net') == ns and (path/'stat').read_text().split(') ',1)[1].split()[0] != 'Z':
                members.append(int(path.name))
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            pass
    return members


def stop_cgi():
    if CGI is None or CGI.poll() is not None:
        return
    CGI.terminate()
    try:
        CGI.wait(timeout=3)
    except subprocess.TimeoutExpired:
        CGI.kill()
        CGI.wait(timeout=3)


def group_members(pgid, started_ticks):
    rows = []
    for path in Path('/proc').iterdir():
        if not path.name.isdigit():
            continue
        try:
            fields = (path/'stat').read_text().split(') ',1)[1].split()
            if int(fields[2]) != pgid or fields[0] == 'Z':
                continue
            uid_line = next(line for line in (path/'status').read_text().splitlines() if line.startswith('Uid:'))
            uid = int(uid_line.split()[2])
            row = {'pid':int(path.name), 'ppid':int(fields[1]), 'pgid':int(fields[2]),
                   'session':int(fields[3]), 'start_ticks':int(fields[19]), 'uid':uid}
            need(row['session'] == pgid and row['start_ticks'] >= started_ticks
                 and uid in {0,os.geteuid()}, 'OWNED_PROCESS_GROUP_IDENTITY_MISMATCH')
            rows.append(row)
        except (FileNotFoundError, ProcessLookupError):
            pass
    return sorted(rows,key=lambda row:row['pid'])


def cleanup_group(process, start_ticks):
    before = group_members(process.pid,start_ticks)
    signals = []
    for sig, grace in [(signal.SIGTERM,3),(signal.SIGKILL,3)]:
        if not group_members(process.pid,start_ticks):
            break
        try:
            os.killpg(process.pid,sig)
            signals.append(sig.name)
        except ProcessLookupError:
            pass
        end = time.monotonic()+grace
        while time.monotonic() < end and group_members(process.pid,start_ticks):
            time.sleep(0.05)
    if process.poll() is None:
        try:
            process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            pass
    after = group_members(process.pid,start_ticks)
    result = {'status':'PASS' if not after and process.poll() is not None else 'BLOCKED',
              'pgid':process.pid,'earliest_created_start_ticks':start_ticks,
              'live_members_before':before,'signals':signals,'live_members_after':after,
              'wrapper_reaped':process.poll() is not None, 'command_lines_exported':False}
    return result


def remove_owned(root, uid, expected):
    owned_dir(root, uid, expected)
    count = 0
    for current, dirs, files in os.walk(root, followlinks=False):
        for name in dirs + files:
            p = Path(current)/name
            st = p.lstat()
            need(st.st_uid == uid and not stat.S_ISLNK(st.st_mode)
                 and (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)),
                 'UNEXPECTED_OWNED_TREE_ENTRY')
            count += 1
    shutil.rmtree(root)
    need(not root.exists() and not root.is_symlink(), 'OWNED_TREE_CLEANUP_INCOMPLETE')
    return {'status':'PASS', 'filesystem_descendants_removed':count, 'root_removed':True,
            'before_identity':expected, 'symlinks_seen':0}


def run_worker(args):
    global CGI
    signal.signal(signal.SIGTERM, stop_signal)
    signal.signal(signal.SIGINT, stop_signal)
    os.umask(0o077)
    root = Path(args.owned_root)
    expected = json.loads(args.owned_identity)
    uid, gid = args.owner_uid, args.owner_gid
    report = {'schema':'synthetic.cgi-photo-capability/v1', 'status':'BLOCKED',
              'started_utc':now(), 'phase':'ISOLATION_PREFLIGHT', 'cgi_invocations':0,
              'installations':0, 'downloads':0, 'database_statements':0,
              'product_loaded':False, 'browser_started':False, 'external_delivery':False,
              'worker_process':{'pid':os.getpid(),'pgid':os.getpgrp(),'session':os.getsid(0)}}
    before_components = {}
    try:
        need(sys.platform == 'linux' and os.geteuid() == 0 and uid > 0 and gid > 0,
             'FRESH_NAMESPACE_PRIVILEGE_DROP_REQUIRED')
        need(sys.version_info[:3] == (3,12,3), 'PINNED_PYTHON_VERSION_MISMATCH')
        inner_ns = os.readlink('/proc/self/ns/net')
        need(inner_ns != args.outer_netns, 'FRESH_NETWORK_NAMESPACE_REQUIRED')
        report['network_before'] = network_state()
        need(not namespace_members(inner_ns), 'NONEMPTY_NETWORK_NAMESPACE')
        owned_dir(root, uid, expected)
        need(root.parent == Path('/tmp') and re.fullmatch(r'gd-[a-z0-9_]{8}', root.name)
             and not any(root.iterdir()), 'FRESH_SYNTHETIC_RUNTIME_REQUIRED')
        os.setgroups([])
        os.setgid(gid)
        os.setuid(uid)
        need(os.geteuid() == uid and os.getegid() == gid and not os.getgroups(),
             'PRIVILEGE_DROP_FAILED')
        report['runtime'] = {'path':str(root), 'path_bytes':len(os.fsencode(root)),
                             'identity':identity(root), 'cgi_uid':uid, 'cgi_gid':gid,
                             'supplementary_groups':[], 'fresh_network_namespace':True}
        report['phase'] = 'INPUT_PIN_PREFLIGHT'
        profile_raw = (HERE/'CGI-PROFILE.json').read_bytes()
        probe_raw = (HERE/'photo-capabilities.php').read_bytes()
        need(sha(profile_raw) == args.profile_sha256 and sha(probe_raw) == args.probe_sha256,
             'WORKER_INPUT_PIN_MISMATCH')
        profile = json.loads(profile_raw)
        report['profile_sha256'] = sha(profile_raw)
        report['probe_sha256'] = sha(probe_raw)
        report['phase'] = 'INSTALLED_COMPONENT_PREFLIGHT'
        components = [('cgi', Path(profile['binary']))]
        components += [(name, Path(profile['extension_dir'])/(name+'.so'))
                       for name in profile['baseline_extensions']]
        components += [('gd', Path(profile['existing_gd_module']))]
        report['components'] = {}
        for name, path in components:
            report['current_component'] = name
            report['current_component_path'] = str(path)
            need(path.exists(), 'PINNED_CGI_MISSING' if name == 'cgi' else
                 'EXISTING_GD_MODULE_MISSING' if name == 'gd' else 'BASELINE_EXTENSION_MISSING')
            row = installed_file(path, executable=name == 'cgi')
            report['components'][name] = row
            before_components[name] = row
        report.pop('current_component', None)
        report.pop('current_component_path', None)
        report['phase'] = 'OWNED_FIXTURE_PREPARATION'
        for name in ['f','t','u','probe']:
            (root/name).mkdir(mode=0o700)
            owned_dir(root/name, uid)
        fixture = base64.b64decode(profile['fixture']['base64'], validate=True)
        need(len(fixture) == 99 and sha(fixture) == profile['fixture']['sha256'],
             'SYNTHETIC_FIXTURE_PIN_MISMATCH')
        (root/'f/synthetic.png').write_bytes(fixture)
        (root/'f/synthetic.png').chmod(0o600)
        probe = root/'probe/photo-capabilities.php'
        probe.write_bytes(probe_raw)
        probe.chmod(0o600)
        report['fixture'] = {'bytes':len(fixture), 'sha256':sha(fixture),
                             'relative_path':'f/synthetic.png', 'outside_webroot':True}
        argv = [profile['binary'], '-n']
        for extension in profile['baseline_extensions']:
            argv += ['-d', 'extension='+extension]
        argv += ['-d', 'extension='+profile['existing_gd_module']]
        for key, value in profile['ini'].items():
            argv += ['-d', key+'='+value.replace('__OWNED_ROOT__', str(root))]
        argv += ['-d','cgi.force_redirect='+profile['cgi_force_redirect'],'-f',str(probe)]
        canonical_argv = [arg.replace(str(root),'__OWNED_ROOT__') for arg in argv]
        report['canonical_argv'] = canonical_argv
        report['canonical_argv_sha256'] = sha(json.dumps(canonical_argv, separators=(',',':')).encode())
        env = dict(CLEAN_ENV, GATEWAY_INTERFACE='CGI/1.1', SERVER_PROTOCOL='HTTP/1.1',
                   REQUEST_METHOD='GET', REQUEST_URI='/capabilities.php', SCRIPT_NAME='/capabilities.php',
                   SCRIPT_FILENAME=str(probe), REDIRECT_STATUS='200', SERVER_NAME='synthetic.example.test',
                   HTTP_HOST='synthetic.example.test', HTTPS='on', SERVER_PORT='443',
                   REMOTE_ADDR='127.0.0.1', SERVER_ADDR='127.0.0.1',
                   PROBE_OWNED_ROOT=str(root), PROBE_EXPECT_UID=str(uid),
                   PROBE_EXPECT_DISABLED=profile['ini']['disable_functions'])
        report['phase'] = 'CGI_CAPABILITY_INVOCATION'
        report['cgi_started_utc'] = now()
        report['cgi_invocations'] = 1
        started = time.monotonic()
        CGI = subprocess.Popen(argv, cwd=root, env=env, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        report['cgi_process'] = {'pid':CGI.pid,'pgid':os.getpgid(CGI.pid),'session':os.getsid(CGI.pid)}
        need(report['cgi_process']['pgid'] == os.getpgrp()
             and report['cgi_process']['session'] == os.getsid(0), 'CGI_PROCESS_GROUP_MISMATCH')
        try:
            raw, error_raw = CGI.communicate(timeout=profile['cgi_timeout_seconds'])
        except subprocess.TimeoutExpired:
            stop_cgi()
            report['cgi_exit_code'] = CGI.returncode
            report['cgi_timeout_seconds'] = profile['cgi_timeout_seconds']
            raise Stop('CGI_CAPABILITY_TIMEOUT') from None
        finally:
            report['cgi_elapsed_ms'] = round((time.monotonic()-started)*1000,3)
            report['cgi_finished_utc'] = now()
        report['cgi_exit_code'] = CGI.returncode
        need(len(raw) <= 32768 and len(error_raw) <= 32768, 'BOUNDED_CGI_OUTPUT_EXCEEDED')
        report['cgi_stdout_bytes'] = len(raw)
        report['cgi_stderr'] = {'bytes':len(error_raw), 'sha256':sha(error_raw), 'raw_exported':False}
        log = root/'probe.log'
        log_raw = log.read_bytes() if log.exists() else b''
        report['php_log'] = {'bytes':len(log_raw), 'sha256':sha(log_raw), 'raw_exported':False}
        headers, separator, body = raw.partition(b'\r\n\r\n')
        framed = bool(separator and b'content-type: application/json' in headers.lower()
                      and len(headers) < 2048)
        value = None
        if framed:
            try:
                candidate = json.loads(body)
                if isinstance(candidate,dict) and candidate.get('schema') == 'synthetic.cgi-photo-capabilities/v1':
                    value = candidate
                    report['capabilities'] = value
            except (ValueError,TypeError):
                pass
        # Preserve a valid bounded measurement even when an independent
        # exit/log guard blocks acceptance; raw CGI bytes never leave runtime.
        need(CGI.returncode == 0, 'CGI_PROCESS_EXIT_NONZERO')
        need(not error_raw and not log_raw, 'CGI_WARNING_OR_ERROR_LOGGED')
        need(framed, 'CGI_RESPONSE_FRAMING_MISMATCH')
        need(value is not None, 'CGI_RECEIPT_SCHEMA')
        report['phase'] = value['phase']
        need(value['status'] == 'PASS', value.get('reason','CGI_CAPABILITIES_BLOCKED'))
        report['network_after'] = network_state()
        report['system_components_unchanged'] = all(installed_file(Path(row['path']), name == 'cgi') == row
             for name, row in before_components.items())
        need(report['system_components_unchanged'], 'INSTALLED_COMPONENT_CHANGED')
        need(not namespace_members(inner_ns), 'UNEXPECTED_NAMESPACE_PROCESS')
        report['status'] = 'PASS'
        report['phase'] = 'COMPLETE'
    except Exception as error:
        report['reason'] = safe_error(error)
        report['error_type'] = type(error).__name__
    finally:
        try:
            stop_cgi()
            report['cleanup'] = remove_owned(root, uid, expected)
            report['cleanup']['cgi_process_reaped'] = CGI is None or CGI.poll() is not None
            need(report['cleanup']['cgi_process_reaped'], 'CGI_PROCESS_CLEANUP_INCOMPLETE')
        except Exception as error:
            report['status'] = 'BLOCKED'
            report['cleanup'] = {'status':'BLOCKED','reason':safe_error(error)}
            report.setdefault('reason','OWNED_RUNTIME_CLEANUP_FAILED')
        report['finished_utc'] = now()
        report['started_msk'] = msk(report['started_utc'])
        report['finished_msk'] = msk(report['finished_utc'])
    print(json.dumps(report, separators=(',',':'), ensure_ascii=True))
    return {'PASS':0,'FAIL':1,'BLOCKED':2}[report['status']]


def run_local(argv):
    result = subprocess.run(argv, cwd=ROOT, env=CLEAN_ENV, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10)
    need(result.returncode == 0 and len(result.stdout) < 65536, 'READ_ONLY_COMMAND_FAILED')
    return result.stdout.decode().strip()


def main():
    report = {'schema':'synthetic.cgi-photo-capability-execution/v1', 'status':'BLOCKED',
              'started_utc':now(), 'phase':'OWNER_REQUEST_PREFLIGHT',
              'isolated_diagnostic_invocations':0, 'installations':0, 'downloads':0,
              'database_statements':0, 'product_loaded':False, 'browser_started':False,
              'automatic_retries':0, 'maximum_attempts':1}
    process = None
    process_start_ticks = None
    runtime = None
    runtime_identity = None
    inputs_before = {}
    output = ROOT/'cgi-capability-output'
    output_created = False
    output_identity = None
    try:
        need(not output.exists() and not output.is_symlink(), 'FRESH_OUTPUT_DIRECTORY_REQUIRED')
        output.mkdir(mode=0o700)
        owned_dir(output, os.geteuid())
        output_created = True
        output_identity = identity(output)
        need(os.environ.get('GITHUB_EVENT_NAME') == 'push'
             and os.environ.get('GITHUB_RUN_ATTEMPT') == '1', 'FIRST_PUSH_ATTEMPT_ONLY')
        commit = run_local(['/usr/bin/git','rev-parse','HEAD'])
        before = os.environ.get('CAPABILITY_EVENT_BEFORE','')
        need(re.fullmatch(r'[a-f0-9]{40}',commit) and commit == os.environ.get('GITHUB_SHA'), 'CHECKOUT_SHA')
        need(re.fullmatch(r'[a-f0-9]{40}',before) and before != '0'*40, 'PREPARATION_SHA')
        diff = run_local(['/usr/bin/git','diff','--name-status',before,commit]).splitlines()
        need(diff == ['A\t'+REQUEST_PATH], 'ONE_NEW_CAPABILITY_REQUEST_REQUIRED')
        request_file = ROOT/REQUEST_PATH
        no_links(request_file)
        request = json.loads(request_file.read_bytes())
        need(set(request) == {'schema','preparation_commit','maximum_attempts','automatic_retries','inputs'},
             'EXACT_REQUEST_FIELDS_REQUIRED')
        need(request['schema'] == 'synthetic.cgi-photo-capability-request/v1'
             and request['preparation_commit'] == before and request['maximum_attempts'] == 1
             and request['automatic_retries'] == 0, 'SINGLE_REVIEWED_ATTEMPT_REQUIRED')
        need(set(request['inputs']) == INPUTS, 'EXACT_SYNTHETIC_INPUT_SET_REQUIRED')
        for name, expected in request['inputs'].items():
            path = HERE/name
            no_links(path)
            need(path.is_file() and path.stat().st_uid == os.geteuid()
                 and re.fullmatch(r'[a-f0-9]{64}',expected), 'INPUT_OWNER_OR_HASH_FORMAT')
            inputs_before[name] = sha(path.read_bytes())
            need(inputs_before[name] == expected, 'REVIEWED_INPUT_HASH_MISMATCH')
        profile = json.loads((HERE/'CGI-PROFILE.json').read_bytes())
        report.update(checkout_commit=commit, preparation_commit=before, request_path=REQUEST_PATH,
                      input_hashes=inputs_before, run_id=os.environ.get('GITHUB_RUN_ID'))
        report['image'] = {key:os.environ.get(key) for key in profile['image']}
        report['image_matches'] = report['image'] == profile['image']
        need(report['image_matches'], 'PINNED_PREVIOUS_IMAGE_MISMATCH')
        need(sys.version_info[:3] == (3,12,3), 'PINNED_PYTHON_VERSION_MISMATCH')
        for path in ['/usr/bin/sudo','/usr/bin/unshare','/usr/bin/env']:
            installed_file(Path(path), executable=True)
        need(os.geteuid() > 0 and os.getegid() > 0, 'UNPRIVILEGED_WORKFLOW_OWNER_REQUIRED')
        runtime = Path(tempfile.mkdtemp(prefix='gd-',dir='/tmp'))
        runtime.chmod(0o700)
        owned_dir(runtime, os.geteuid())
        runtime_identity = identity(runtime)
        outer_ns = os.readlink('/proc/self/ns/net')
        argv = ['/usr/bin/sudo','-n','/usr/bin/env','-i',
                *[key+'='+value for key,value in CLEAN_ENV.items()],
                '/usr/bin/unshare','--net','/usr/bin/python3','-I','-B',str(HERE/'dispatch.py'),
                '--worker','--outer-netns',outer_ns,'--owned-root',str(runtime),
                '--owned-identity',json.dumps(runtime_identity,separators=(',',':')),
                '--owner-uid',str(os.geteuid()),'--owner-gid',str(os.getegid()),
                '--profile-sha256',inputs_before['CGI-PROFILE.json'],
                '--probe-sha256',inputs_before['photo-capabilities.php']]
        report['phase'] = 'ISOLATED_CAPABILITY_CHECK'
        report['isolated_diagnostic_invocations'] = 1
        # A conservative pre-spawn lower bound survives a failed /proc leader read.
        # Popen retains the unreaped child PID; cleanup never expands beyond that
        # newly created session/process group, its owners and this time bound.
        process_start_ticks = max(0,int(float(Path('/proc/uptime').read_text().split()[0])
                                      *os.sysconf('SC_CLK_TCK'))-2)
        process = subprocess.Popen(argv,cwd=ROOT,env=CLEAN_ENV,stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
        report['process_group_start'] = {'pgid':process.pid,
                                        'earliest_created_start_ticks':process_start_ticks,
                                        'leader_identity_captured':False}
        leader_stat = (Path('/proc')/str(process.pid)/'stat').read_text().split(') ',1)[1].split()
        need(int(leader_stat[2]) == process.pid and int(leader_stat[3]) == process.pid,
             'OWNED_PROCESS_GROUP_LEADER_MISMATCH')
        need(int(leader_stat[19]) >= process_start_ticks, 'OWNED_PROCESS_GROUP_START_MISMATCH')
        report['process_group_start'].update(leader_start_ticks=int(leader_stat[19]),
                                            leader_identity_captured=True,
                                            members=group_members(process.pid,process_start_ticks))
        started = time.monotonic()
        try:
            raw, errors = process.communicate(timeout=profile['outer_timeout_seconds'])
            report['outer_timeout'] = False
        except subprocess.TimeoutExpired:
            report['outer_timeout'] = True
            os.killpg(process.pid, signal.SIGTERM)
            try:
                raw, errors = process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                raw, errors = process.communicate(timeout=5)
        report['elapsed_ms'] = round((time.monotonic()-started)*1000,3)
        report['worker_exit_code'] = process.returncode
        report['worker_stderr'] = {'bytes':len(errors), 'sha256':sha(errors), 'raw_exported':False}
        need(len(raw) <= 65536 and len(errors) <= 65536, 'BOUNDED_WORKER_OUTPUT_EXCEEDED')
        primary = None
        try:
            candidate = json.loads(raw)
            if isinstance(candidate,dict) and candidate.get('schema') == 'synthetic.cgi-photo-capability/v1':
                primary = candidate
                report['primary'] = primary
        except (ValueError,TypeError):
            pass
        # Retain actual CGI/cleanup measurements before outer acceptance gates.
        need(not errors, 'ISOLATION_WORKER_STDERR')
        need(not report['outer_timeout'], 'ISOLATED_CAPABILITY_CHECK_TIMEOUT')
        need(primary is not None, 'WORKER_RECEIPT_SCHEMA')
        need(primary['worker_process']['pgid'] == process.pid
             and primary['worker_process']['session'] == process.pid, 'WORKER_PROCESS_GROUP_MISMATCH')
        need(process.returncode == {'PASS':0,'FAIL':1,'BLOCKED':2}.get(primary['status']), 'WORKER_STATUS_EXIT_MISMATCH')
        report['status'] = primary['status']
        report['phase'] = primary['phase']
        if primary.get('reason'):
            report['reason'] = primary['reason']
    except Exception as error:
        report['reason'] = safe_error(error)
        report['error_type'] = type(error).__name__
    finally:
        if process is not None and process_start_ticks is not None:
            try:
                report['process_group_cleanup'] = cleanup_group(process,process_start_ticks)
                if report['process_group_cleanup']['status'] != 'PASS':
                    report['status'] = 'BLOCKED'
                    report['reason'] = 'OWNED_WORKER_CLEANUP_FAILED'
            except Exception as error:
                report['process_group_cleanup'] = {'status':'BLOCKED','reason':safe_error(error)}
                report['status'] = 'BLOCKED'
                report['reason'] = 'OWNED_WORKER_CLEANUP_FAILED'
        if runtime is not None:
            try:
                if runtime.exists() or runtime.is_symlink():
                    need(process is None or report.get('process_group_cleanup',{}).get('status') == 'PASS',
                         'OWNED_RUNTIME_RETAINED_UNTIL_PROCESSES_STOP')
                    report['outer_cleanup'] = remove_owned(runtime,os.geteuid(),runtime_identity)
                else:
                    report['outer_cleanup'] = {'status':'PASS','worker_removed_root':True,'root_absent':True}
            except Exception as error:
                report['outer_cleanup'] = {'status':'BLOCKED','reason':safe_error(error)}
                report['status'] = 'BLOCKED'
                report['reason'] = 'OWNED_OUTER_CLEANUP_FAILED'
        if inputs_before:
            report['inputs_unchanged'] = all(sha((HERE/name).read_bytes()) == pin for name,pin in inputs_before.items())
            if not report['inputs_unchanged']:
                report['status'] = 'BLOCKED'
                report['reason'] = 'INPUT_CHANGED_DURING_DIAGNOSTIC'
        report['finished_utc'] = now()
        report['started_msk'] = msk(report['started_utc'])
        report['finished_msk'] = msk(report['finished_utc'])
        encoded = json.dumps(report,ensure_ascii=True,indent=2).encode()+b'\n'
        need(len(encoded) <= 65536, 'FINAL_RECEIPT_BOUND_EXCEEDED')
        if output_created:
            owned_dir(output,os.geteuid(),output_identity)
            (output/'CGI-CAPABILITY.json').write_bytes(encoded)
            (output/'CGI-CAPABILITY.json').chmod(0o600)
        packed = base64.b64encode(encoded).decode()
        chunks = [packed[i:i+4096] for i in range(0,len(packed),4096)]
        print('CGI_CAPABILITY_RECEIPT_SHA256='+sha(encoded))
        for index, chunk in enumerate(chunks,1):
            print('CGI_CAPABILITY_RECEIPT_CHUNK='+str(index)+'/'+str(len(chunks))+':'+chunk)
        print(json.dumps({'status':report['status'],'isolated_diagnostics':report['isolated_diagnostic_invocations'],
                          'reason':report.get('reason'),'installations':0,'downloads':0}))
    return {'PASS':0,'FAIL':1,'BLOCKED':2}[report['status']]


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--worker',action='store_true')
    parser.add_argument('--outer-netns')
    parser.add_argument('--owned-root')
    parser.add_argument('--owned-identity')
    parser.add_argument('--owner-uid',type=int)
    parser.add_argument('--owner-gid',type=int)
    parser.add_argument('--profile-sha256')
    parser.add_argument('--probe-sha256')
    args = parser.parse_args()
    raise SystemExit(run_worker(args) if args.worker else main())
