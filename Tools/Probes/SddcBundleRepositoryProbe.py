# Copyright (c) 2026 Broadcom. All Rights Reserved.
# Broadcom Confidential. The term "Broadcom" refers to Broadcom Inc.
# and/or its subsidiaries.
#
# =============================================================================
#
# SOFTWARE LICENSE AGREEMENT
#
# Copyright (c) CA, Inc. All rights reserved.
#
# You are hereby granted a non-exclusive, worldwide, royalty-free license
# under CA, Inc.'s copyrights to use, copy, modify, and distribute this
# software in source code or binary form for use in connection with CA, Inc.
# products.
#
# This copyright notice shall be included in all copies or substantial
# portions of the software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
# FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
# IN THE SOFTWARE.
#
# =============================================================================
"""LCM repository evidence, read-only unless temporary I/O is explicitly requested."""

import datetime
import json
import os
from pathlib import Path
import pwd
import re
import subprocess
import sys

CONF_DIR = Path('/opt/vmware/vcf/lcm/lcm-app/conf')
PROPERTY = 'nfs.mount.dir'


def validate_config_locations(conf_dir, argv, environ):
    """Allow explicit standard LCM sources; reject other Spring source overrides."""
    standard_files = [conf_dir / name for name in ('application-prod.properties', 'application.properties')]
    allowed = {
        'spring.config.location': ','.join('file:' + str(path) for path in standard_files),
        'spring.config.additional-location': 'file:' + str(conf_dir) + '/',
    }
    overrides = []
    for arg in argv:
        if not any(key in arg.lower() for key in ('spring.config.', 'spring.application.json')):
            continue
        if not arg.startswith(('-D', '--')) or '=' not in arg:
            raise ValueError('UNSUPPORTED_CONFIG_OVERRIDE')
        overrides.append(tuple(arg[2:].split('=', 1)))
    for key, value in environ.items():
        if key.startswith('SPRING_CONFIG_') or key == 'SPRING_APPLICATION_JSON':
            name = {'SPRING_CONFIG_LOCATION': 'spring.config.location',
                    'SPRING_CONFIG_ADDITIONAL_LOCATION': 'spring.config.additional-location'}.get(key)
            overrides.append((name, value))
    for name, value in overrides:
        if name not in allowed or value != allowed[name]:
            raise ValueError('UNSUPPORTED_CONFIG_OVERRIDE')
        if name == 'spring.config.location' and not all(path.is_file() for path in standard_files):
            raise ValueError('UNSUPPORTED_CONFIG_SOURCE')


def configured_mount(conf_dir, argv, environ):
    """Resolve the known property; reject unmodeled Spring configuration sources."""
    profile_args = [arg.split('=', 1)[1] for arg in argv if arg.startswith(('-Dspring.profiles.active=', '--spring.profiles.active='))]
    if any(value != 'prod' for value in profile_args) or environ.get('SPRING_PROFILES_ACTIVE', 'prod') != 'prod':
        raise ValueError('UNSUPPORTED_ACTIVE_PROFILE')
    if any(any(key in environ.get(name, '') for key in ('nfs.mount.dir', 'spring.config.', 'spring.profiles.', 'spring.application.json'))
           for name in ('JAVA_TOOL_OPTIONS', '_JAVA_OPTIONS', 'JDK_JAVA_OPTIONS')):
        raise ValueError('UNSUPPORTED_JVM_CONFIG_OVERRIDE')
    validate_config_locations(conf_dir, argv, environ)
    if any(key.startswith('SPRING_PROFILES_') and key != 'SPRING_PROFILES_ACTIVE' for key in environ):
        raise ValueError('UNSUPPORTED_CONFIG_OVERRIDE')
    if list(conf_dir.glob('application*.yml')) or list(conf_dir.glob('application*.yaml')):
        raise ValueError('UNSUPPORTED_CONFIG_SOURCE')
    values = []
    sources = []
    for config in sorted(conf_dir.glob('application*.properties')):
        sources.append(config)
        for line in config.read_text(encoding='utf-8').splitlines():
            if line.lstrip().startswith(('#', '!')):
                continue
            if re.match(r'^\s*spring\.(config\.|application\.json)', line):
                raise ValueError('UNSUPPORTED_CONFIG_SOURCE')
            profile = re.match(r'^\s*spring\.profiles\.active\s*[=:]\s*(.*?)\s*$', line)
            if profile and profile.group(1) != 'prod':
                raise ValueError('UNSUPPORTED_ACTIVE_PROFILE')
            match = re.match(r'^\s*nfs\.mount\.dir\s*(?:[=:]|\s)\s*(.*?)\s*$', line)
            if match:
                value = match.group(1)
                if '\\' in value or '${' in value:
                    raise ValueError('UNSUPPORTED_PROPERTY_ENCODING')
                values.append(value)
    if len(values) != 1:
        raise ValueError('AMBIGUOUS_OR_MISSING_CONFIG')
    value = environ.get('NFS_MOUNT_DIR', values[0])
    for prefix in ('-Dnfs.mount.dir=', '--nfs.mount.dir='):
        matches = [arg[len(prefix):] for arg in argv if arg.startswith(prefix)]
        if len(matches) > 1:
            raise ValueError('AMBIGUOUS_CONFIG_OVERRIDE')
        if matches:
            value = matches[0]
    if not isinstance(value, str) or not value.startswith('/') or value == '/' or '\x00' in value or '\n' in value:
        raise ValueError('INVALID_CONFIGURED_PATH')
    return os.path.normpath(value), sources


def mount_evidence(mountinfo, path):
    """Match the actual mount point, not an ancestor filesystem containing a directory."""
    records = []
    for line in mountinfo.splitlines():
        fields = line.split()
        if len(fields) < 10 or '-' not in fields:
            raise ValueError('INVALID_MOUNTINFO')
        separator = fields.index('-')
        if separator + 3 >= len(fields):
            raise ValueError('INVALID_MOUNTINFO')
        target = re.sub(r'\\([0-7]{3})', lambda match: chr(int(match.group(1), 8)), fields[4])
        if target == path:
            options = set(fields[5].split(',')) | set(fields[separator + 3].split(','))
            records.append((fields[separator + 1], options))
    if len(records) > 1:
        raise ValueError('AMBIGUOUS_MOUNT')
    if not records:
        return {'MountPresent': False, 'MountWritable': None, 'FilesystemType': ''}
    filesystem, options = records[0]
    writable = None
    if 'ro' in options:
        writable = False
    elif 'rw' in options:
        writable = True
    return {'MountPresent': True, 'MountWritable': writable, 'FilesystemType': filesystem}


def running_identity(unit_text, status_text):
    """Use the running process credentials, not root's access or an assumed account."""
    unit = dict(line.split('=', 1) for line in unit_text.splitlines() if '=' in line)
    pid = int(unit.get('MainPID', '0'))
    if pid <= 0 or unit.get('ActiveState') != 'active':
        raise ValueError('LCM_NOT_RUNNING')
    status = dict(line.split(':', 1) for line in status_text.splitlines() if ':' in line)
    uids = [int(value) for value in status['Uid'].split()]
    gids = [int(value) for value in status['Gid'].split()]
    if len(uids) != 4 or len(gids) != 4 or len(set(uids)) != 1 or len(set(gids)) != 1:
        raise ValueError('UNSUPPORTED_PROCESS_CREDENTIALS')
    uid, gid = uids[1], gids[1]
    if uid != 0 and int(status.get('CapEff', '0').strip(), 16) != 0:
        raise ValueError('UNSUPPORTED_PROCESS_CAPABILITIES')
    expected = unit.get('User') or 'root'
    expected_uid = int(expected) if expected.isdigit() else pwd.getpwnam(expected).pw_uid
    if expected_uid != uid:
        raise ValueError('LCM_IDENTITY_CHANGED')
    return pid, uid, gid, [int(value) for value in status.get('Groups', '').split()]


def security_context(path):
    """Reject a different service security domain instead of claiming equivalent access."""
    try:
        return path.read_text().strip()
    except OSError as error:
        if error.errno in (2, 22, 95):
            return None
        raise


def service_permissions(path, uid, gid, groups):
    """Drop to the service credentials in a child and ask only access(2) questions."""
    script = ('import json,os,sys; p,u,g,gs=json.loads(sys.argv[1]); '
              'os.setgroups(gs); os.setgid(g); os.setuid(u); '
              'print(json.dumps(dict(ReadAllowed=os.access(p,os.R_OK),'
              'WriteAllowed=os.access(p,os.W_OK),SearchAllowed=os.access(p,os.X_OK))))')
    result = subprocess.run([sys.executable, '-B', '-c', script, json.dumps([path, uid, gid, groups])],
                            capture_output=True, text=True, check=True, timeout=10)
    return json.loads(result.stdout)


def service_io_probe(path, uid, gid, groups):
    """Create, verify, and remove one exclusive probe file as the running service identity."""
    script = r'''import json, os, sys, tempfile
p, u, g, gs = json.loads(sys.argv[1])
os.setgroups(gs)
os.setgid(g)
os.setuid(u)
result = dict(WriteProbePerformed=True, WriteProbeSucceeded=False, WriteProbeCleanupVerified=False)
name = None
fd = None
try:
    fd, name = tempfile.mkstemp(prefix='.vcf-upgrade-precheck-', suffix='.probe', dir=p)
    payload = os.urandom(64)
    with os.fdopen(fd, 'w+b') as stream:
        fd = None
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())
        stream.seek(0)
        result['WriteProbeSucceeded'] = stream.read() == payload
except OSError:
    result['WriteProbeSucceeded'] = False
finally:
    if fd is not None:
        os.close(fd)
    if name is None:
        result['WriteProbeCleanupVerified'] = True
    else:
        try:
            os.unlink(name)
            result['WriteProbeCleanupVerified'] = not os.path.lexists(name)
        except OSError:
            result['WriteProbeCleanupVerified'] = False
print(json.dumps(result, separators=(',', ':')))
'''
    result = subprocess.run([sys.executable, '-B', '-c', script, json.dumps([path, uid, gid, groups])],
                            capture_output=True, text=True, check=True, timeout=15)
    return json.loads(result.stdout)


def collect(do_write_probe=False):
    evidence = dict(SchemaVersion=1, ApplianceName=os.uname().nodename,
                    ObservedUtc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    ConfiguredPath='', ResolvedPath='', ServiceUser='', ServiceUid=None,
                    MountPresent=None, MountWritable=None, FilesystemType='',
                    ReadAllowed=None, WriteAllowed=None, SearchAllowed=None,
                    CollectionErrorCode='', WriteProbePerformed=False)
    try:
        unit_result = subprocess.run(['systemctl', 'show', 'lcm.service', '--property=MainPID',
                                      '--property=User', '--property=ActiveState'],
                                     capture_output=True, text=True, check=True, timeout=10)
        unit = dict(line.split('=', 1) for line in unit_result.stdout.splitlines() if '=' in line)
        pid = int(unit.get('MainPID', '0'))
        if pid <= 0:
            raise ValueError('LCM_NOT_RUNNING')
        process = Path('/proc') / str(pid)
        pid, uid, gid, groups = running_identity(unit_result.stdout, (process / 'status').read_text())
        evidence.update(ServiceUser=pwd.getpwuid(uid).pw_name, ServiceUid=uid)
        if os.readlink('/proc/self/ns/mnt') != os.readlink(str(process / 'ns/mnt')):
            raise ValueError('UNSUPPORTED_MOUNT_NAMESPACE')
        argv = (process / 'cmdline').read_bytes().decode('utf-8').rstrip('\x00').split('\x00')
        environ = dict(item.split('=', 1) for item in (process / 'environ').read_bytes().decode('utf-8').split('\x00') if '=' in item)
        path, sources = configured_mount(CONF_DIR, argv, environ)
        evidence['ConfiguredPath'] = path
        boot = next(int(line.split()[1]) for line in Path('/proc/stat').read_text().splitlines() if line.startswith('btime '))
        start_ticks = int((process / 'stat').read_text().rsplit(')', 1)[1].split()[19])
        start_time = boot + start_ticks / os.sysconf('SC_CLK_TCK')
        if any(source.stat().st_mtime > start_time + 1 for source in sources):
            raise ValueError('CONFIG_NEWER_THAN_LCM_PROCESS')
        real_path = os.path.realpath(path)
        evidence['ResolvedPath'] = real_path
        evidence.update(mount_evidence((process / 'mountinfo').read_text(), real_path))
        if evidence['MountPresent'] is False or evidence['MountWritable'] is False:
            return evidence
        if security_context(Path('/proc/self/attr/current')) != security_context(process / 'attr/current'):
            raise ValueError('UNSUPPORTED_SECURITY_CONTEXT')
        evidence.update(service_permissions(real_path, uid, gid, groups))
        if do_write_probe:
            evidence['WriteProbePerformed'] = True
            evidence.update(service_io_probe(real_path, uid, gid, groups))
        current_pid = subprocess.run(['systemctl', 'show', 'lcm.service', '--property=MainPID', '--value'],
                                     capture_output=True, text=True, check=True, timeout=10)
        if int(current_pid.stdout.strip()) != pid or running_identity(unit_result.stdout, (process / 'status').read_text())[1:] != (uid, gid, groups):
            raise ValueError('LCM_PROCESS_CHANGED_DURING_PROBE')
    except ValueError as error:
        code = str(error)
        evidence['CollectionErrorCode'] = code if re.fullmatch(r'[A-Z_]+', code) else 'INVALID_EVIDENCE'
    except Exception:
        evidence['CollectionErrorCode'] = 'PROBE_UNAVAILABLE'
    return evidence


if __name__ == '__main__':
    print(json.dumps(collect(do_write_probe='--write-probe' in sys.argv[1:]), separators=(',', ':')))
