"""Parse the restricted TOML syntax of the load profiles harness/load.py generates."""
import json
import re


_STRING = re.compile(r'"(?:[^"\\\x00-\x1f]|\\["\\bfnrt]|\\u[0-9a-fA-F]{4})*"')
_NUMBER = re.compile(r'-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?(?![0-9A-Za-z_.])')
_BOOL = re.compile(r'(?:true|false)(?![0-9A-Za-z_-])')
_KEY = re.compile(r'[A-Za-z0-9_-]+')


def _value(text, i):
    """The value at text[i:] (a string, number, boolean, array or inline table) and the index after it."""
    for pattern in (_STRING, _NUMBER):
        match = pattern.match(text, i)
        if match:
            # JSON and this profile's TOML subset share string and number syntax.
            return json.loads(match.group()), match.end()
    match = _BOOL.match(text, i)
    if match:
        return match.group() == 'true', match.end()
    if text.startswith('[', i):
        return _sequence(text, i + 1, ']', lambda j: _value(text, j))
    if text.startswith('{', i):
        table = {}

        def entry(j):
            key = _KEY.match(text, j)
            if not key or not text.startswith(' = ', key.end()) or key.group() in table:
                raise ValueError(f'invalid inline table: {text}')
            table[key.group()], j = _value(text, key.end() + 3)
            return None, j
        _, end = _sequence(text, i + 1, '}', entry)
        return table, end
    raise ValueError(f'invalid value: {text[i:]}')


def _sequence(text, i, close, item):
    """Comma-separated items up to `close`: (their values, the index after `close`)."""
    values = []
    i = _space(text, i)
    if text.startswith(close, i):
        return values, i + 1
    while True:
        value, i = item(i)
        values.append(value)
        i = _space(text, i)
        if text.startswith(close, i):
            return values, i + 1
        if not text.startswith(',', i):
            raise ValueError(f'invalid sequence: {text}')
        i = _space(text, i + 1)


def _space(text, i):
    while i < len(text) and text[i] == ' ':
        i += 1
    return i


def loads(text):
    result = {}
    current = None
    # the sections so far; a traffic group's own ones (traffic_groups.*) are its, each group's once
    sections = set()
    for line in text.splitlines():
        if not line:
            continue
        if line.startswith('[') and line.endswith(']'):
            if line == '[[traffic_groups]]':
                section = 'traffic_groups'
                if 'output' in sections:
                    raise ValueError('traffic_groups after output')
                sections = {name for name in sections if not name.startswith('traffic_groups.')}
                current = {}
                result.setdefault(section, []).append(current)
                sections.add(section)
                continue
            section = line[1:-1]
            if section in ('experiment', 'output'):
                current = {}
                result[section] = current
            elif section in ('traffic_groups.protocol_config', 'traffic_groups.sampling_policy',
                             'traffic_groups.traffic_policy') and 'traffic_groups' in sections:
                key = section.split('.')[1]
                if key in result['traffic_groups'][-1]:
                    raise ValueError(f'duplicate key: {key}')
                current = {}
                result['traffic_groups'][-1][key] = current
            else:
                raise ValueError(f'invalid section: {line}')
            if section in sections:
                raise ValueError(f'duplicate section: {section}')
            sections.add(section)
            continue
        key, separator, value = line.partition(' = ')
        if current is None or not separator or not _KEY.fullmatch(key) or key in current:
            raise ValueError(f'invalid assignment: {line}')
        parsed, end = _value(value, 0)
        if end != len(value):
            raise ValueError(f'invalid assignment: {line}')
        current[key] = parsed
    return result
