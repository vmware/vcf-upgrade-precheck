"""Create build evidence for one Docker release archive."""

import argparse
import hashlib
import json
import re
import tarfile
from pathlib import Path


ARCHITECTURES = ('amd64', 'arm64')
BLOCKING_SEVERITIES = {'HIGH', 'CRITICAL'}


def read_json(path):
    return json.loads(path.read_text(encoding='utf-8'))


def sha256(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def filenames(architecture):
    return {
        'archive': f'vcf-upgrade-precheck-docker-linux-{architecture}.tar.gz',
        'sbom': f'{architecture}.cdx.json',
        'scan': f'{architecture}.trivy.json',
    }


def archive_image_id(path, architecture, source):
    with tarfile.open(path, 'r:gz') as archive:
        [image] = json.load(archive.extractfile('manifest.json'))
        config = archive.extractfile(image['Config']).read()
    metadata = json.loads(config)
    if (metadata.get('os'), metadata.get('architecture')) != ('linux', architecture):
        raise ValueError(f'{path.name} does not contain the expected linux/{architecture} image')
    labels = metadata.get('config', {}).get('Labels') or {}
    revision = labels.get('org.opencontainers.image.revision')
    if revision != source:
        raise ValueError(f'{path.name} has no matching build revision for {source}; rebuild it from that commit')
    return 'sha256:' + hashlib.sha256(config).hexdigest()


def check_scan(report, image_id):
    if (report.get('SchemaVersion') != 2 or report['Metadata']['ImageID'] != image_id
            or not isinstance(report.get('Results'), list)):
        raise ValueError('Trivy report does not identify the release image')
    if not any(result.get('Class') == 'os-pkgs' and result.get('Packages') for result in report['Results']):
        raise ValueError('Trivy report has no operating system package inventory')
    blocking = sorted({finding['VulnerabilityID'] for result in report['Results']
                       for finding in result.get('Vulnerabilities') or []
                       if finding['Severity'] in BLOCKING_SEVERITIES})
    if blocking:
        raise ValueError('Blocking vulnerability findings: ' + ', '.join(blocking))


def create_manifest(directory, architecture, source):
    if not re.fullmatch(r'[0-9a-f]{40}', source):
        raise ValueError('An exact source commit SHA is required')
    files = {role: directory / name for role, name in filenames(architecture).items()}
    image_id = archive_image_id(files['archive'], architecture, source)
    check_scan(read_json(files['scan']), image_id)
    sbom = read_json(files['sbom'])
    properties = sbom.get('metadata', {}).get('component', {}).get('properties', [])
    sbom_ids = [item['value'] for item in properties if item.get('name') == 'aquasecurity:trivy:ImageID']
    if sbom.get('bomFormat') != 'CycloneDX' or not sbom.get('components') or sbom_ids != [image_id]:
        raise ValueError('Container SBOM does not identify the release image or has no components')
    manifest = {
        'schemaVersion': 2,
        'sourceCommit': source,
        'platform': f'linux/{architecture}',
        'imageId': image_id,
        'files': {role: {'name': path.name, 'sha256': sha256(path)} for role, path in files.items()},
    }
    output = directory / f'{architecture}.release.json'
    output.write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest='action', required=True)
    create = actions.add_parser('create')
    create.add_argument('source')
    create.add_argument('directory', type=Path)
    create.add_argument('architecture', choices=ARCHITECTURES)
    options = parser.parse_args()
    try:
        create_manifest(options.directory, options.architecture, options.source)
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError) as error:
        parser.exit(1, f'{error}\n')


if __name__ == '__main__':
    main()
