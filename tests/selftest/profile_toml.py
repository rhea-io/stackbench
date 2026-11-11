"""Parse the restricted TOML syntax of the load profiles harness/load.py generates."""
import json
import re


_STRING = r'"(?:[^"\\\x00-\x1f]|\\["\\bfnrt]|\\u[0-9a-fA-F]{4})*"'
_NUMBER = r'-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?'
_VALUE = re.compile(rf'(?:{_STRING}|{_NUMBER}|\[(?:\s*{_NUMBER}\s*(?:,\s*{_NUMBER}\s*)*)?\])')
_KEY = re.compile(r'[A-Za-z0-9_-]+')


def loads(text):
    result = {}
    current = None
    sections = set()
    for line in text.splitlines():
        if not line:
            continue
        if line.startswith('[') and line.endswith(']'):
            if line == '[[traffic_groups]]':
                section = 'traffic_groups'
                if section in sections:
                    raise ValueError('duplicate traffic_groups')
                current = {}
                result[section] = [current]
            else:
                section = line[1:-1]
                if section in ('experiment', 'output'):
                    current = {}
                    result[section] = current
                elif section in ('traffic_groups.protocol_config', 'traffic_groups.sampling_policy',
                                 'traffic_groups.traffic_policy') and 'traffic_groups' in sections:
                    key = section.split('.')[1]
                    if key in result['traffic_groups'][0]:
                        raise ValueError(f'duplicate key: {key}')
                    current = {}
                    result['traffic_groups'][0][key] = current
                else:
                    raise ValueError(f'invalid section: {line}')
            if section in sections:
                raise ValueError(f'duplicate section: {section}')
            sections.add(section)
            continue
        key, separator, value = line.partition(' = ')
        if current is None or not separator or not _KEY.fullmatch(key) or not _VALUE.fullmatch(value) or key in current:
            raise ValueError(f'invalid assignment: {line}')
        # JSON and this profile's TOML subset share string, number and array syntax.
        current[key] = json.loads(value)
    return result
