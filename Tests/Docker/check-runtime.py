"""Run inside the release container to check the Compose security boundary."""

import os
import shutil
import stat
import time
import urllib.error
import urllib.request
from pathlib import Path


assert (os.getuid(), os.getgid()) == (10001, 10001)
status = dict(line.split(':', 1) for line in Path('/proc/1/status').read_text().splitlines())
assert int(status['CapEff'], 16) == 0
assert status['NoNewPrivs'].strip() == '1'
assert os.statvfs('/').f_flag & os.ST_RDONLY
for path in ('/tmp', '/home/precheck', '/data'):
    assert os.access(path, os.W_OK), path
for binary in ('ssh', 'curl', 'mount', 'pebble', 'pip', 'pip3'):
    assert shutil.which(binary) is None, binary

port = os.environ.get('VCF_UPGRADE_PRECHECK_DOCKER_PORT', '18766')
url = f'http://127.0.0.1:{port}/api/environments'
for attempt in range(60):
    try:
        with urllib.request.urlopen(url, timeout=2):
            raise AssertionError('Anonymous API request succeeded')
    except urllib.error.HTTPError as error:
        assert error.code == 401, error.code
        break
    except urllib.error.URLError:
        time.sleep(1)
else:
    raise AssertionError('VCF Upgrade PreCheck did not start within 60 seconds')

token_path = Path('/data/Run/server.token')
assert token_path.stat().st_uid == 10001
assert stat.S_IMODE(token_path.stat().st_mode) == 0o600
request = urllib.request.Request(url, headers={'Authorization': f'Bearer {token_path.read_text().strip()}'})
with urllib.request.urlopen(request, timeout=5) as response:
    assert response.status == 200
