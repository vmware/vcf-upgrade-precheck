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
"""Observe native version-sync policy and decisions without changing inventory."""
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import time
import zipfile
from urllib.parse import urlencode
from urllib.request import build_opener, HTTPRedirectHandler, ProxyHandler

CONF = Path('/etc/vmware/vcf/operationsmanager')
ARGFILE = CONF / 'vcf-operations-manager.conf'
PROPERTY = 'check.lcm.isVersionSyncRequired'
LIMIT = 128
ACTIVE_CONFIG = re.compile(r'(?:config/)?application(?:-(?:prod|get_plugin|h2_plugin))?\.(?:properties|ya?ml)$')


class CollectionTimeout(RuntimeError):
    pass


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def native_boolean(value, modern):
    if not isinstance(value, str) or len(value) > 128 or not value.isascii() or any(ord(char) < 32 and char not in '\t\r\n' for char in value) or "'" in value or '${' in value or '#{' in value or '\\' in value:
        raise ValueError('UNSUPPORTED_POLICY_VALUE')
    if modern:
        return value.strip().lower() != 'false'
    if value.strip().lower() not in ('true', 'false'):
        raise ValueError('UNSUPPORTED_POLICY_VALUE')
    return value.strip().lower() == 'true'


def properties(text):
    if not text.isascii():
        raise ValueError('UNSUPPORTED_CONFIG_ENCODING')
    result = {}
    for line in text.splitlines():
        if line.lstrip().startswith(('#---', '!---')):
            raise ValueError('UNSUPPORTED_CONFIG_ENCODING')
        if not line.strip() or line.lstrip().startswith(('#', '!')):
            continue
        if line.rstrip().endswith('\\') or line.lstrip().startswith('#---'):
            raise ValueError('UNSUPPORTED_CONFIG_ENCODING')
        match = re.match(r'^\s*([^\s=:]+)\s*(?:[=:]|\s)\s*(.*?)\s*$', line)
        if not match:
            raise ValueError('UNSUPPORTED_CONFIG_ENCODING')
        key, value = match.groups()
        if '\\' in key or key in result:
            raise ValueError('AMBIGUOUS_CONFIG')
        supported_controls = {
            'spring.config.activate.on-profile': 'prod',
            'spring.profiles.group.prod': 'get_plugin,h2_plugin',
            'spring.profiles.include': 'get_plugin,h2_plugin',
            'spring.application.name': 'vcf_om',
        }
        normalized = re.sub(r'[._-]', '', key).lower()
        if normalized.startswith(('springconfig', 'springprofiles', 'springapplication', 'springmain', 'springcloud', 'contextinitializer', 'contextlistener')) and supported_controls.get(key) != value:
            raise ValueError('UNSUPPORTED_CONFIG_SOURCE')
        if re.sub(r'[._-]', '', key).lower() == 'checklcmisversionsyncrequired' and key != PROPERTY:
            raise ValueError('AMBIGUOUS_POLICY_OVERRIDE')
        result[key] = value
    return result


def resolve_policy(argv, environ, files, modern):
    """Accept only a known prod launch and explicit standard external config directory."""
    if environ.get('SPRING_PROFILES_ACTIVE') != 'prod':
        raise ValueError('UNSUPPORTED_PROFILE')
    if environ.get('SPRING_CONFIG_ADDITIONAL_LOCATION') != 'file:' + str(CONF) + '/':
        raise ValueError('UNSUPPORTED_CONFIG_SOURCE')
    allowed_env = {'SPRING_PROFILES_ACTIVE', 'SPRING_CONFIG_ADDITIONAL_LOCATION'}
    if any(re.sub(r'[._-]', '', key).lower().startswith(('spring', 'contextinitializer', 'contextlistener')) and key not in allowed_env for key in environ):
        raise ValueError('UNSUPPORTED_CONFIG_SOURCE')
    if any(environ.get(key, '').strip() for key in ('JAVA_TOOL_OPTIONS', '_JAVA_OPTIONS', 'JDK_JAVA_OPTIONS')):
        raise ValueError('UNSUPPORTED_JVM_OPTIONS')
    if any((re.sub(r'[._-]', '', arg[2:].split('=', 1)[0]).lower().startswith(('spring', 'contextinitializer', 'contextlistener')) and not arg == '-Dspring.profiles.active=prod') or (arg.startswith('--') and arg != '--add-opens' and not arg.startswith('--add-opens='))
           for arg in argv):
        raise ValueError('UNSUPPORTED_CONFIG_OVERRIDE')
    value = None
    for name in ('classpath/application.properties', 'classpath/application-prod.properties', 'application.properties', 'application-prod.properties'):
        if name in files:
            value = properties(files[name]).get(PROPERTY, value)
    aliases = [key for key in environ if re.sub(r'[._-]', '', key).lower() == 'checklcmisversionsyncrequired']
    if aliases:
        if aliases != ['CHECK_LCM_ISVERSIONSYNCREQUIRED']:
            raise ValueError('AMBIGUOUS_POLICY_OVERRIDE')
        value = environ[aliases[0]]
    explicit = [arg.split('=', 1)[1] for arg in argv if arg.startswith('-D' + PROPERTY + '=')]
    if len(explicit) > 1:
        raise ValueError('AMBIGUOUS_POLICY_OVERRIDE')
    if explicit:
        value = explicit[0]
    for arg in argv:
        if arg.startswith('-D'):
            key = arg[2:].split('=', 1)[0]
            if re.sub(r'[._-]', '', key).lower() == 'checklcmisversionsyncrequired' and key != PROPERTY:
                raise ValueError('AMBIGUOUS_POLICY_OVERRIDE')
    if value is None:
        raise ValueError('MISSING_EXTERNAL_POLICY')
    return native_boolean(value, modern)


def validate_launch(argv, jar):
    if not argv or Path(argv[0]).name != 'java':
        raise ValueError('UNSUPPORTED_MANAGER_PROCESS')
    index = 1
    while index < len(argv):
        arg = argv[index]
        if arg == '--add-opens' or arg.startswith('--add-opens='):
            target = arg.partition('=')[2]
            if arg == '--add-opens' and index + 1 < len(argv):
                index += 1
                target = argv[index]
            if not re.fullmatch(r'(?:java|jdk)\.[A-Za-z0-9_.]+/[A-Za-z0-9_.]+=ALL-UNNAMED', target):
                raise ValueError('UNSUPPORTED_JVM_OPTIONS')
            index += 1
            continue
        if arg == '-jar' and argv[index + 1:] == [str(jar)]:
            return
        if arg == '-cp' and len(argv[index + 1:]) == 2 and argv[-1] == 'org.springframework.boot.loader.JarLauncher':
            paths = argv[index + 1].split(':')
            if paths[-1] == str(jar) and len(paths) == len(set(paths)) and all(
                    re.fullmatch(r'/opt/vmware/vcf/fips/(?:bc-fips|bctls-fips|bcutil-fips)-[0-9.]+\.jar', path)
                    for path in paths[:-1]):
                return
        if not arg.startswith(('-D', '-Xmx', '-Xms', '-XX:')) or arg.startswith(('-Xbootclasspath', '-XX:Flags=')):
            raise ValueError('UNSUPPORTED_MANAGER_PROCESS')
        if arg.startswith('-D') and re.sub(r'[._-]', '', arg[2:].split('=', 1)[0]).lower().startswith(('loader', 'java', 'jdk')) and arg != '-Djavax.xml.ws.spi.Provider=com.sun.xml.ws.spi.ProviderImpl':
            raise ValueError('UNSUPPORTED_JVM_OPTIONS')
        index += 1
    raise ValueError('UNSUPPORTED_MANAGER_PROCESS')


def packaged_config(jar):
    files = {}
    scanned_bytes = 0
    with zipfile.ZipFile(jar) as archive:
        for entry in archive.infolist():
            name = entry.filename
            relative = name[17:] if name.startswith('BOOT-INF/classes/') else name
            if ACTIVE_CONFIG.fullmatch(relative):
                if name not in ('BOOT-INF/classes/application.properties', 'BOOT-INF/classes/application-prod.properties'):
                    raise ValueError('UNSUPPORTED_CONFIG_SOURCE')
                if entry.file_size > 1048576:
                    raise ValueError('SOURCE_TOO_LARGE')
                key = 'classpath/' + Path(name).name
                if key in files:
                    raise ValueError('AMBIGUOUS_CONFIG')
                files[key] = archive.read(entry).decode('utf-8', errors='strict')
            if name.startswith('BOOT-INF/lib/') and name.endswith('.jar'):
                scanned_bytes += entry.file_size
                if entry.file_size > 67108864 or scanned_bytes > 536870912:
                    raise ValueError('SOURCE_TOO_LARGE')
                with zipfile.ZipFile(io.BytesIO(archive.read(entry))) as dependency:
                    for item in dependency.infolist():
                        if ACTIVE_CONFIG.fullmatch(item.filename):
                            if not item.filename.endswith('.properties') or item.file_size > 1048576:
                                raise ValueError('UNSUPPORTED_CONFIG_SOURCE')
                            auxiliary = properties(dependency.read(item).decode('utf-8', errors='strict'))
                            if any(re.sub(r'[._-]', '', key).lower().startswith((
                                    'checklcmisversionsyncrequired', 'springconfig', 'springprofiles',
                                    'springapplication', 'springmain', 'springcloud', 'contextinitializer',
                                    'contextlistener')) for key in auxiliary):
                                raise ValueError('UNSUPPORTED_CONFIG_SOURCE')
    return files


def read_text(path, limit=1048576):
    with path.open('rb') as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError('SOURCE_TOO_LARGE')
    return data.decode('utf-8', errors='strict')


def snapshot():
    unit = subprocess.run(['systemctl', 'show', 'operationsmanager', '--property=MainPID', '--property=ActiveState'],
                          capture_output=True, text=True, check=True, timeout=5)
    fields = dict(line.split('=', 1) for line in unit.stdout.splitlines() if '=' in line)
    pid = int(fields.get('MainPID', '0'))
    if pid <= 0 or fields.get('ActiveState') != 'active':
        raise ValueError('OPERATIONS_MANAGER_NOT_RUNNING')
    proc = Path('/proc') / str(pid)
    argv = read_text(proc / 'cmdline').rstrip('\0').split('\0')
    jar = Path('/opt/vmware/vcf/operationsmanager/vcf-operations-manager.jar')
    raw_stat = read_text(proc / 'stat')
    start_ticks = int(raw_stat[raw_stat.rfind(')') + 2:].split()[19])
    boot = next(int(line.split()[1]) for line in read_text(Path('/proc/stat')).splitlines() if line.startswith('btime '))
    started = boot + start_ticks / os.sysconf('SC_CLK_TCK')
    environ = dict(part.split('=', 1) for part in read_text(proc / 'environ').rstrip('\0').split('\0') if '=' in part)
    sources = {}
    expanded = []
    for arg in argv:
        if arg.startswith('@'):
            if arg != '@' + str(ARGFILE):
                raise ValueError('UNSUPPORTED_ARGUMENT_FILE')
            text = read_text(ARGFILE)
            if re.search(r'[\\"\'@]', text):
                raise ValueError('UNSUPPORTED_ARGUMENT_FILE')
            expanded.extend(' '.join(line for line in text.splitlines() if not line.lstrip().startswith('#')).split())
            sources[ARGFILE] = text
        else:
            expanded.append(arg)
    validate_launch(expanded, jar)
    files = packaged_config(jar)
    artifacts = [jar]
    if '-cp' in expanded:
        for item in expanded[expanded.index('-cp') + 1].split(':')[:-1]:
            dependency = Path(item)
            if packaged_config(dependency):
                raise ValueError('UNSUPPORTED_CONFIG_SOURCE')
            artifacts.append(dependency)
    for path in CONF.glob('application*'):
        if not path.is_file() or path.name not in ('application.properties', 'application-prod.properties'):
            raise ValueError('UNSUPPORTED_CONFIG_SOURCE')
        files[path.name] = read_text(path)
        sources[path] = files[path.name]
    cwd = (proc / 'cwd').resolve(strict=True)
    for directory in (cwd, cwd / 'config'):
        if directory.exists() and any(directory.glob('application*')):
            raise ValueError('UNSUPPORTED_CONFIG_SOURCE')
    if (cwd / 'config').is_dir() and any(path.is_dir() for path in (cwd / 'config').iterdir()):
        raise ValueError('UNSUPPORTED_CONFIG_SOURCE')
    if not sources or any(path.stat().st_mtime >= started for path in [*artifacts, *sources]):
        raise ValueError('CONFIG_CHANGED_SINCE_START')
    stamp = [(str(path), hashlib.sha256(text.encode()).hexdigest()) for path, text in sources.items()]
    for path in artifacts:
        stat = path.stat()
        stamp.append((str(path), str((stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns))))
    return (pid, start_ticks, sorted(stamp), argv, sorted(environ.items())), expanded, environ, files


def validate_requests(payload):
    if not isinstance(payload, dict) or set(payload) != {'Manager', 'ModernPolicy', 'Requests'}:
        raise ValueError('INVALID_REQUEST')
    manager = payload['Manager']
    if not isinstance(manager, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{1,252}', manager):
        raise ValueError('INVALID_MANAGER')
    if type(payload['ModernPolicy']) is not bool:
        raise ValueError('INVALID_PROFILE')
    requests = payload['Requests']
    if not isinstance(requests, list) or not 1 <= len(requests) <= LIMIT:
        raise ValueError('REQUEST_LIMIT')
    seen = set()
    for request in requests:
        if not isinstance(request, dict) or set(request) != {'ResourceType', 'ResourceId', 'ActualVersion'}:
            raise ValueError('INVALID_RESOURCE')
        if request['ResourceType'] not in ('VCENTER', 'ESX_HOST', 'NSX_T_MANAGER', 'VXRAIL'):
            raise ValueError('INVALID_RESOURCE')
        if not isinstance(request['ResourceId'], str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', request['ResourceId']):
            raise ValueError('INVALID_RESOURCE')
        if not isinstance(request['ActualVersion'], str) or not re.fullmatch(r'[0-9]+(?:[.-][0-9]+){1,8}', request['ActualVersion']):
            raise ValueError('INVALID_VERSION')
        identity = (request['ResourceType'], request['ResourceId'])
        if identity in seen:
            raise ValueError('DUPLICATE_RESOURCE')
        seen.add(identity)
    return requests


def observe(payload, take_snapshot=snapshot, opener=None, clock=time.monotonic):
    requests = validate_requests(payload)
    before, argv, environ, files = take_snapshot()
    enabled = resolve_policy(argv, environ, files, payload['ModernPolicy'])
    opener = opener or build_opener(ProxyHandler({}), NoRedirect())
    deadline = clock() + 30
    observations = []
    for request in requests:
        required = True
        if enabled:
            remaining = deadline - clock()
            if remaining <= 0:
                break
            query = urlencode({'resourceType': request['ResourceType'], 'resourceId': request['ResourceId'], 'productVersion': request['ActualVersion']})
            try:
                with opener.open('http://127.0.0.1/lcm/inventory/is-version-sync-needed?' + query, timeout=min(5, remaining)) as response:
                    if response.status != 200:
                        break
                    data = response.read(17)
                    if len(data) > 16:
                        break
                    required = json.loads(data)
                    if type(required) is not bool:
                        break
            except (OSError, ValueError):
                break
        observations.append(dict(request, SyncRequired=required))
    after, _, _, _ = take_snapshot()
    if before != after:
        raise ValueError('MANAGER_POLICY_CHANGED_DURING_COLLECTION')
    return {'SchemaVersion': 1, 'Manager': payload['Manager'], 'PolicyEnabled': enabled, 'Observations': observations,
            'Complete': len(observations) == len(requests)}


def main():
    previous_handler = signal.getsignal(signal.SIGALRM)
    try:
        payload = json.loads(base64.b64decode('__VCF_EXEMPTION_PAYLOAD__'))
        signal.signal(signal.SIGALRM, collection_timeout)
        signal.setitimer(signal.ITIMER_REAL, 45)
        print(json.dumps(observe(payload), separators=(',', ':')))
    except Exception:
        print(json.dumps({'SchemaVersion': 1, 'ErrorCode': 'POLICY_OR_DECISION_UNAVAILABLE'}))
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous_handler)


def collection_timeout(signum, frame):
    raise CollectionTimeout('COLLECTION_DEADLINE')


if __name__ == '__main__':
    main()
