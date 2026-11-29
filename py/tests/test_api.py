import io
import pathlib
import pytest
import yara_x


def test_syntax_error():
  compiler = yara_x.Compiler()
  with pytest.raises(yara_x.CompileError):
    compiler.add_source('bad rule')


def test_bad_variable_type():
  compiler = yara_x.Compiler()
  with pytest.raises(TypeError):
    compiler.define_global()


def test_relaxed_re_syntax():
  compiler = yara_x.Compiler(relaxed_re_syntax=True)
  compiler.add_source(r'rule test {strings: $a = /\Release/ condition: $a}')
  rules = compiler.build()
  matching_rules = rules.scan(b'Release').matching_rules
  assert len(matching_rules) == 1


def test_error_on_slow_pattern():
  compiler = yara_x.Compiler(error_on_slow_pattern=True)
  with pytest.raises(yara_x.CompileError):
    compiler.add_source(r'rule test {strings: $a = /a.*/ condition: $a}')


def test_invalid_rule_name_regexp():
  compiler = yara_x.Compiler()
  with pytest.raises(ValueError):
    compiler.allowed_rule_name("(AXS|ERS")


def test_invalid_allowed_metadata_regexp():
  compiler = yara_x.Compiler()
  with pytest.raises(ValueError):
    compiler.allowed_metadata('author', yara_x.MetaType.STRING, regexp='(AXS|ERS')

def test_ignore_invalid_rules():
  compiler = yara_x.Compiler(ignore_invalid_rules=True)
  compiler.ignore_module("foo")
  # "test" should be ignored because it depends on an ignored module.
  # "test2" should be ignored because it depends on an ignored rule (test).
  # "test3" should be ignored because it is a compilation error.
  compiler.add_source(r'import "foo" rule test { condition: foo.bar == 1 } rule test2 { condition: test } rule test3 { condition: AXSERS }')
  assert len(compiler.ignored_rules()) == 3
  assert compiler.ignored_rules()[0].name == 'test'
  assert compiler.ignored_rules()[0].message == 'depends on ignored module `foo`'
  assert compiler.ignored_rules()[0].reason == yara_x.IgnoredRuleReason.IgnoredModule
  assert compiler.ignored_rules()[1].name == 'test2'
  assert compiler.ignored_rules()[1].message == 'depends on ignored rule `test`'
  assert compiler.ignored_rules()[1].reason == yara_x.IgnoredRuleReason.IgnoredRule
  assert compiler.ignored_rules()[2].name == 'test3'
  assert compiler.ignored_rules()[2].message == 'error: unknown identifier `AXSERS`'
  assert compiler.ignored_rules()[2].reason == yara_x.IgnoredRuleReason.CompileError
  # Turn off ignore_invalid_rules and we should raise a compile error now.
  compiler.ignore_invalid_rules(False)
  with pytest.raises(yara_x.CompileError):
    compiler.add_source(r'rule test { condition: AXSERS }')

def test_int_globals():
  compiler = yara_x.Compiler()
  compiler.define_global('some_int', 1)
  compiler.add_source('rule test {condition: some_int == 1}')
  rules = compiler.build()

  scanner = yara_x.Scanner(rules)
  matching_rules = scanner.scan(b'').matching_rules
  assert len(matching_rules) == 1

  scanner.set_global('some_int', 2)
  matching_rules = scanner.scan(b'').matching_rules
  assert len(matching_rules) == 0

  scanner.set_global('some_int', 1)
  matching_rules = scanner.scan(b'').matching_rules
  assert len(matching_rules) == 1


def test_float_globals():
  compiler = yara_x.Compiler()
  compiler.define_global('some_float', 1.0)
  compiler.add_source('rule test {condition: some_float == 1.0}')
  rules = compiler.build()

  scanner = yara_x.Scanner(rules)
  matching_rules = scanner.scan(b'').matching_rules
  assert len(matching_rules) == 1

  scanner.set_global('some_float', 2.0)
  matching_rules = scanner.scan(b'').matching_rules
  assert len(matching_rules) == 0

  scanner.set_global('some_float', 1.0)
  matching_rules = scanner.scan(b'').matching_rules
  assert len(matching_rules) == 1


def test_str_globals():
  compiler = yara_x.Compiler()
  compiler.define_global('some_str', 'foo')
  compiler.add_source('rule test {condition: some_str == "foo"}')
  rules = compiler.build()

  scanner = yara_x.Scanner(rules)
  matching_rules = scanner.scan(b'').matching_rules
  assert len(matching_rules) == 1

  scanner.set_global('some_str', 'bar')
  matching_rules = scanner.scan(b'').matching_rules
  assert len(matching_rules) == 0

  scanner.set_global('some_str', 'foo')
  matching_rules = scanner.scan(b'').matching_rules
  assert len(matching_rules) == 1

def test_dict_globals():
  compiler = yara_x.Compiler()
  compiler.define_global('some_dict', {"foo": "bar"})
  compiler.add_source('rule test {condition: some_dict.foo == "bar"}')
  rules = compiler.build()

  scanner = yara_x.Scanner(rules)
  matching_rules = scanner.scan(b'').matching_rules
  assert len(matching_rules) == 1

  scanner.set_global('some_dict', {"foo": "foo"})
  matching_rules = scanner.scan(b'').matching_rules
  assert len(matching_rules) == 0

  scanner.set_global('some_dict', {"foo": "bar"})
  matching_rules = scanner.scan(b'').matching_rules
  assert len(matching_rules) == 1

def test_namespaces():
  compiler = yara_x.Compiler()
  compiler.new_namespace('foo')
  compiler.add_source('rule foo {strings: $foo = "foo" condition: $foo}')
  compiler.new_namespace('bar')
  compiler.add_source('rule bar {strings: $bar = "bar" condition: $bar}')
  rules = compiler.build()
  matching_rules = rules.scan(b'foobar').matching_rules

  assert len(matching_rules) == 2

  assert matching_rules[0].identifier == 'foo'
  assert matching_rules[0].namespace == 'foo'
  assert len(matching_rules[0].patterns) == 1
  assert matching_rules[0].patterns[0].identifier == '$foo'
  assert len(matching_rules[0].patterns[0].matches) == 1
  assert matching_rules[0].patterns[0].matches[0].offset == 0
  assert matching_rules[0].patterns[0].matches[0].length == 3
  assert matching_rules[0].patterns[0].matches[0].xor_key is None

  assert matching_rules[1].identifier == 'bar'
  assert matching_rules[1].namespace == 'bar'
  assert len(matching_rules[1].patterns) == 1
  assert matching_rules[1].patterns[0].identifier == '$bar'
  assert len(matching_rules[1].patterns[0].matches) == 1
  assert matching_rules[1].patterns[0].matches[0].offset == 3
  assert matching_rules[1].patterns[0].matches[0].length == 3
  assert matching_rules[1].patterns[0].matches[0].xor_key is None


def test_metadata():
  rules = yara_x.compile(r'''
	rule test {
		meta:
			foo = 1
			bar = 2.0
			baz = true
			qux = "qux"
			quux = "qu\x00x"
		condition:
		  true
	}
	''')

  matching_rules = rules.scan(b'').matching_rules

  assert matching_rules[0].metadata == (
      ("foo", 1),
      ("bar", 2.0),
      ("baz", True),
      ("qux", "qux"),
      ("quux", b"qu\x00x"),
  )

  rules = yara_x.compile('rule test { meta: raw_nul = "qu\x00x" condition: true }')
  matching_rules = rules.scan(b'').matching_rules
  assert matching_rules[0].metadata == (("raw_nul", b"qu\x00x"),)


def test_tags():
  rules = yara_x.compile('''
	rule test : tag1 tag2 {
		condition:
		  true
	}
	''')

  matching_rules = rules.scan(b'').matching_rules

  assert matching_rules[0].tags == ("tag1", "tag2")


def test_compile_and_scan():
  rules = yara_x.compile('rule foo {strings: $a = "foo" condition: $a}')
  matching_rules = rules.scan(b'foobar').matching_rules
  assert len(matching_rules) == 1
  assert matching_rules[0].identifier == 'foo'
  assert matching_rules[0].namespace == 'default'
  assert len(matching_rules[0].patterns) == 1
  assert matching_rules[0].patterns[0].identifier == '$a'


def test_compiler_and_scanner():
  rules = yara_x.compile('rule foo {strings: $a = "foo" condition: $a}')
  matching_rules = rules.scan(b'foobar').matching_rules
  assert len(matching_rules) == 1
  assert matching_rules[0].identifier == 'foo'
  assert matching_rules[0].namespace == 'default'
  assert len(matching_rules[0].patterns) == 1
  assert matching_rules[0].patterns[0].identifier == '$a'


def test_xor_key():
  rules = yara_x.compile('rule foo {strings: $a = "foo" xor condition: $a}')
  matching_rules = rules.scan(b'\xCC\xC5\xC5').matching_rules
  assert len(matching_rules) == 1
  assert matching_rules[0].identifier == 'foo'
  assert matching_rules[0].namespace == 'default'
  assert len(matching_rules[0].patterns) == 1
  assert matching_rules[0].patterns[0].identifier == '$a'
  assert len(matching_rules[0].patterns[0].matches) == 1
  assert matching_rules[0].patterns[0].matches[0].xor_key == 0xAA


def test_scanner_timeout():
  compiler = yara_x.Compiler()
  compiler.add_source(
      'rule foo {condition: for all i in (0..100000000000) : ( true )}')
  scanner = yara_x.Scanner(compiler.build())
  scanner.set_timeout(1)
  with pytest.raises(yara_x.TimeoutError):
    scanner.scan(b'foobar')

def test_scanner_max_matches_per_pattern():
  compiler = yara_x.Compiler()
  compiler.add_source('rule test {strings: $a = "." condition: #a > 1}')

  scanner = yara_x.Scanner(compiler.build())
  scanner.max_matches_per_pattern(1)
  matching_rules = scanner.scan(b'..').matching_rules
  assert len(matching_rules) == 0

  scanner.max_matches_per_pattern(2)
  matching_rules = scanner.scan(b'..').matching_rules
  assert len(matching_rules) == 1


def test_scanner_max_matches_reached():
  compiler = yara_x.Compiler()
  compiler.add_source('rule test {strings: $a = "foo" condition: #a == 3}')

  scanner = yara_x.Scanner(compiler.build())

  # With the default limit the rule matches and nothing is reported.
  results = scanner.scan(b'foofoofoo')
  assert len(results.matching_rules) == 1
  assert results.max_matches_reached == ()

  # With a limit of 2, `$a` reaches it and the rule doesn't match.
  scanner.max_matches_per_pattern(2)
  results = scanner.scan(b'foofoofoo')
  assert len(results.matching_rules) == 0
  assert len(results.max_matches_reached) == 1

  rule, pattern = results.max_matches_reached[0]
  assert rule.identifier == 'test'
  assert rule.namespace == 'default'
  assert pattern.identifier == '$a'
  assert len(pattern.matches) == 2


def test_scanner_fast_scan():
  compiler = yara_x.Compiler()
  compiler.add_source('rule test {strings: $a = "foo" condition: $a}')

  scanner = yara_x.Scanner(compiler.build())
  scanner.fast_scan(True)
  matching_rules = scanner.scan(b'foofoofoo').matching_rules
  assert len(matching_rules) == 1
  assert len(matching_rules[0].patterns) == 1
  assert len(matching_rules[0].patterns[0].matches) == 1


def test_scan_options():
  if 'test_proto2' not in yara_x.module_names():
    return

  rules = yara_x.compile('import "test_proto2" rule foo {condition: false}')
  options = yara_x.ScanOptions()
  options.set_module_metadata('test_proto2', b'foo bar baz')
  module_outputs = rules.scan_with_options(b'', options).module_outputs
  assert module_outputs['test_proto2']['metadata'] == b'foo bar baz'


def test_module_outputs():
  if 'test_proto2' not in yara_x.module_names():
    return

  import datetime
  rules = yara_x.compile('import "test_proto2" rule foo {condition: false}')
  module_outputs = rules.scan(b'').module_outputs
  assert module_outputs['test_proto2']['int32_one'] == 1
  assert module_outputs['test_proto2']['bytes_foo'] == b'foo'
  assert module_outputs['test_proto2']['bytes_raw'] == b'\xfcH\x83\xe4\xf0\xeb3]\x8bE\x00H'
  assert module_outputs['test_proto2']['timestamp'] == datetime.datetime(2025, 5, 30, 7, 50, 40, tzinfo=datetime.timezone.utc)

def test_scanner_set_module_output():
  # Raw bytes for a `pe.PE` protobuf message with `is_pe = true` and
  # `entry_point = 1`.
  pe_data = b'\x08\x01\x80\x01\x01'

  rules = yara_x.compile('''
import "pe"
rule test {
  condition:
    pe.entry_point == 1
}
''')

  scanner = yara_x.Scanner(rules)
  scanner.set_module_output('pe', pe_data)

  # The data being scanned is empty, but the output for the `pe` module
  # was provided directly.
  matching_rules = scanner.scan(b'').matching_rules
  assert len(matching_rules) == 1

  # The module's output is consumed by the previous scan, so this second
  # scan doesn't find `pe.entry_point` defined.
  matching_rules = scanner.scan(b'').matching_rules
  assert len(matching_rules) == 0

  with pytest.raises(yara_x.ScanError, match='unknown module `foobar`'):
    scanner.set_module_output('foobar', b'')

  with pytest.raises(yara_x.ScanError):
    scanner.set_module_output('pe', b'\xff\xff\xff')


@pytest.mark.parametrize('version_info', [
  {'CompanyName': 'Acme', 'encoding': 'base64', 'value': 'x'},
  {'encoding': 'timestamp', 'value': 'now'},
  {'encoding': 'base64', 'value': 'aGk='},
  {'$bytes': 'aGk='},
  {'$timestamp': '0'},
])
def test_module_outputs_map_not_decoded(version_info):
  # https://github.com/VirusTotal/yara-x/issues/825
  if 'pe' not in yara_x.module_names():
    return

  def ld(tag, payload):  # length-delimited protobuf field
    return tag + bytes([len(payload)]) + payload

  # Raw bytes for a `pe.PE` protobuf message with `is_pe = true` and
  # `version_info` set to the given map.
  pe_data = b'\x08\x01'
  for k, v in version_info.items():
    pe_data += ld(b'\xf2\x02', ld(b'\x0a', k.encode()) + ld(b'\x12', v.encode()))

  rules = yara_x.compile('import "pe" rule test { condition: pe.is_pe }')
  scanner = yara_x.Scanner(rules)
  scanner.set_module_output('pe', pe_data)
  results = scanner.scan(b'')

  assert len(results.matching_rules) == 1
  assert results.module_outputs['pe']['version_info'] == version_info


@pytest.mark.parametrize('timestamp,expected', [
  (0, 'datetime'),
  (-1, 'datetime'),
  (-62135596800, 'datetime'),   # 0001-01-01 00:00:00 UTC (datetime.min)
  (253402300799, 'datetime'),   # 9999-12-31 23:59:59 UTC (RFC 5280 sentinel)
  (-62135596801, 'int'),        # 1s before datetime.min
  (-62167219200, 'int'),        # 0000-01-01 00:00:00 UTC (year 0)
  (253402300800, 'int'),        # 1s after datetime.max
  (-(2**63), 'int'),            # i64::MIN
  (2**63 - 1, 'int'),           # i64::MAX
])
def test_module_outputs_timestamps(timestamp, expected):
  if 'pe' not in yara_x.module_names():
    return

  import datetime

  def varint_i64(n):
    n &= (1 << 64) - 1
    out = bytearray()
    while n >= 0x80:
      out.append((n & 0x7f) | 0x80)
      n >>= 7
    out.append(n)
    return bytes(out)

  # Raw bytes for a `pe.PE` protobuf message with `is_pe = true` (field 1)
  # and `resource_timestamp = timestamp` (field 52, varint tag 0xa0 0x03).
  pe_data = b'\x08\x01\xa0\x03' + varint_i64(timestamp)

  rules = yara_x.compile(
      f'import "pe" rule test {{ condition: pe.is_pe and pe.resource_timestamp == {timestamp} }}'
  )
  scanner = yara_x.Scanner(rules)
  scanner.set_module_output('pe', pe_data)
  results = scanner.scan(b'')

  assert len(results.matching_rules) == 1
  actual = results.module_outputs['pe']['resource_timestamp']
  if expected == 'datetime':
    expected_dt = (
        datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
        + datetime.timedelta(seconds=timestamp)
    )
    assert isinstance(actual, datetime.datetime)
    assert actual == expected_dt
  else:
    assert type(actual) is int
    assert actual == timestamp


def test_ignored_modules():
  compiler = yara_x.Compiler()
  compiler.ignore_module("unsupported_module")
  compiler.add_source(
      'import "unsupported_module" rule foo {condition: true}')
  rules = compiler.build()
  assert len(rules.scan(b'').matching_rules) == 1


def test_serialization():
  rules = yara_x.compile('rule foo {condition: true}')
  f = io.BytesIO()
  rules.serialize_into(f)
  f.seek(0)
  rules = yara_x.Rules.deserialize_from(f)
  assert len(rules.scan(b'').matching_rules) == 1

def test_deserialize_from_bad_reader_raises_ioerror():
  class BadReader:
    def read(self, n):
      return 123

  with pytest.raises(OSError):
    yara_x.Rules.deserialize_from(BadReader())


def tests_compiler_errors():
  compiler = yara_x.Compiler()

  with pytest.raises(yara_x.CompileError):
    compiler.add_source('rule foo { condition: bar }')

  errors = compiler.errors()

  assert len(errors) == 1
  assert errors[0]['type'] == "UnknownIdentifier"
  assert errors[0]['code'] == "E009"
  assert errors[0]['title'] == "unknown identifier `bar`"


def tests_compiler_warnings():
  compiler = yara_x.Compiler()

  compiler.add_source(
      'rule test { strings: $a = {01 [0-1][0-1] 02 } condition: $a }')

  warnings = compiler.warnings()

  assert len(warnings) == 2

  assert warnings[0]['type'] == "ConsecutiveJumps"
  assert warnings[0]['code'] == "consecutive_jumps"
  assert warnings[0]['title'] == "consecutive jumps in hex pattern `$a`"

  assert warnings[1]['type'] == "SlowPattern"
  assert warnings[1]['code'] == "slow_pattern"
  assert warnings[1]['title'] == "slow pattern"


def test_console_log():
  if 'console' not in yara_x.module_names():
      return

  ok = False

  def callback(msg):
    nonlocal ok
    if msg == 'foo':
      ok = True

  compiler = yara_x.Compiler()
  compiler.add_source(
      'import "console" rule foo {condition: console.log("foo")}')
  scanner = yara_x.Scanner(compiler.build())
  scanner.console_log(callback)
  scanner.scan(b'')
  assert ok


def test_format():
  import io
  expected_output = (
      '''rule test {
  strings:
    $a = "foo"

  condition:
    $a at 0
}
''')
  inp = io.StringIO(
      'rule test { strings: $a = "foo" condition: $a at 0 }')
  output = io.StringIO()
  fmt = yara_x.Formatter()
  fmt.format(inp, output)
  result = output.getvalue()
  assert result == expected_output


def test_format_non_ascii_long():
  import io
  # Create a long string with non-ASCII characters.
  # 5000 characters of 'ê' will be 10000 bytes.
  rule_content = 'rule test { strings: $a = "' + 'ê' * 5000 + '" condition: $a }'
  inp = io.StringIO(rule_content)
  output = io.StringIO()
  fmt = yara_x.Formatter()
  # This should not raise "ValueError: read error: failed to write whole buffer"
  fmt.format(inp, output)
  result = output.getvalue()
  assert 'ê' * 5000 in result


def test_module():
  with pytest.raises(ValueError):
    yara_x.Module('AXS')

  if 'pe' not in yara_x.module_names():
    return

  # We aren't interested in testing the actual parsing functionality of the
  # module as that is covered in module tests. Instead we just want to make sure
  # we get a dict object back, and we can do that by passing non-PE data.
  module = yara_x.Module('PE')
  for data in [b'ERS', bytearray(b'ERS'), memoryview(b'ERS')]:
    result = module.invoke(data)
    assert isinstance(result, dict)

  with pytest.raises(BufferError):
    module.invoke(memoryview(b'ERS')[::2])
  with pytest.raises(TypeError):
    module.invoke('ERS')


def test_compiler_disables_includes():
  compiler = yara_x.Compiler()
  compiler.enable_includes(False)

  with pytest.raises(yara_x.CompileError,
                     match="include statements not allowed"):
    compiler.add_source(f'include "foo.yar"\nrule main {{ condition: true }}')


def test_compiler_add_include_dir(tmp_path):
  included = tmp_path / "included.yar"
  included.write_text("rule included { condition: true }")

  for include_dir in (str(tmp_path), pathlib.Path(tmp_path)):
    compiler = yara_x.Compiler()

    with pytest.raises(yara_x.CompileError):
      compiler.add_source(
          'include "included.yar"\nrule main { condition: included }'
      )

    compiler.add_include_dir(include_dir)
    compiler.add_source(
        'include "included.yar"\nrule main { condition: included }'
    )

    rules = compiler.build()
    matching_rules = [r.identifier for r in rules.scan(b"").matching_rules]
    assert matching_rules == ["included", "main"]


def test_compiler_max_warnings():
  compiler = yara_x.Compiler()
  compiler.max_warnings(1)
  compiler.add_source(
      'rule test1 { condition: true } rule test2 { condition: true }')
  assert len(compiler.warnings()) == 1


def test_rules_iterator():
  rules = yara_x.compile('''
rule foo {
  condition:
    true
}
rule bar {
  condition:
    true
}
''')

  rules_list = list(rules)
  assert len(rules_list) == 2
  assert rules_list[0].identifier == 'foo'
  assert rules_list[1].identifier == 'bar'


def test_rules_imports():
  rules = yara_x.compile('''
import "pe"
import "elf"
rule test {
  condition:
    true
}
''')
  assert rules.imports() == ["pe", "elf"]

def test_check_allowed_tags_error():
  rule = '''
  rule test: a b c d { condition: 1 + 1 == 2}
  rule test2: d { condition: 1 + 1 == 2}'''
  compiler = yara_x.Compiler()
  compiler.allowed_tags(['a', 'b'], error = True)
  with pytest.raises(yara_x.CompileError,
                     match="tag `c` not in allowed list"):
    compiler.add_source(rule)
  # The current behavior is stop checking tags on the rule after the first tag
  # fails, but subsequent rules are also checked.
  errors = compiler.errors()
  assert len(errors) == 2
  assert 'tag `c` not in allowed list' in errors[0]['text']
  assert 'tag `d` not in allowed list' in errors[1]['text']

def test_check_allowed_tags_warning():
  compiler = yara_x.Compiler()
  compiler.allowed_tags(['a', 'b'])
  compiler.add_source('rule test: a b c d { condition: 1 + 1 == 2}')
  warnings = compiler.warnings()
  assert len(warnings) == 2
  assert 'tag `c` not in allowed list' in warnings[0]['text']
  assert 'tag `d` not in allowed list' in warnings[1]['text']

def test_check_metadata():
  compiler = yara_x.Compiler()
  compiler.allowed_metadata('a', yara_x.MetaType.STRING)
  compiler.allowed_metadata('b', yara_x.MetaType.STRING, regexp='^bar')
  compiler.add_source('rule test { meta: a = 1 b = "foo" condition: 1 + 1 == 2}')
  warnings = compiler.warnings()
  assert len(warnings) == 2
  assert '`a` must be a string' in warnings[0]['text']
  assert '`b` must be a string that matches `/^bar/`' in warnings[1]['text']

def test_check_rule_name_regexp():
  rule = '''
  rule test { condition: 1 + 1 == 2}
  rule test2 { condition: 1 + 1 == 2}'''
  compiler = yara_x.Compiler()
  compiler.allowed_rule_name('^foo')
  compiler.add_source(rule)
  warnings = compiler.warnings()
  assert len(warnings) == 2
  assert 'this rule name does not match regex `^foo`' in warnings[0]['text']

def test_check_rule_name_regexp_error():
  rule = '''
  rule test { condition: 1 + 1 == 2}
  rule test2 { condition: 1 + 1 == 2}'''
  compiler = yara_x.Compiler()
  compiler.allowed_rule_name('^foo', error = True)
  with pytest.raises(yara_x.CompileError,
                     match=r"this rule name does not match regex `\^foo`"):
    compiler.add_source(rule)
  assert len(compiler.errors()) == 2

def test_scan_releases_gil(tmp_path):
  import threading
  import time

  # This condition keeps the scanner busy for ~100ms without matching. The
  # scan must be much longer than the interpreter's switch interval (5ms).
  rules = yara_x.compile(
      'rule slow { condition: for any i in (0..200000000) : (i == -1) }')
  scanner = yara_x.Scanner(rules)
  options = yara_x.ScanOptions()
  path = tmp_path / 'data'
  path.write_bytes(b'foo')

  def assert_releases_gil(scan):
    # Measures the longest gap during which another Python thread cannot run.
    # Avoids short timeouts like Event.wait(0.001), which quantize to ~15.6ms
    # on Windows. If the GIL is held during `scan`, the probe thread stalls
    # for the entire scan duration (max_gap ~= elapsed).
    started = threading.Event()
    stop = threading.Event()
    max_gap = 0.0

    def probe():
      nonlocal max_gap
      prev = time.monotonic()
      started.set()
      while not stop.is_set():
        now = time.monotonic()
        gap = now - prev
        if gap > max_gap:
          max_gap = gap
        prev = now
      gap = time.monotonic() - prev
      if gap > max_gap:
        max_gap = gap

    thread = threading.Thread(target=probe)
    thread.start()
    started.wait()
    t0 = time.monotonic()
    scan()
    elapsed = time.monotonic() - t0
    stop.set()
    thread.join()
    assert max_gap < elapsed * 0.5, (
        f'GIL appears to have been held during scan '
        f'(max_gap={max_gap:.4f}s, elapsed={elapsed:.4f}s)')

  assert_releases_gil(lambda: rules.scan(b'foo'))
  assert_releases_gil(lambda: rules.scan_with_options(b'foo', options))
  assert_releases_gil(lambda: scanner.scan(b'foo'))
  assert_releases_gil(lambda: scanner.scan_with_options(b'foo', options))
  assert_releases_gil(lambda: scanner.scan_file(str(path)))
  assert_releases_gil(
      lambda: scanner.scan_file_with_options(str(path), options))


def test_scan_in_parallel():
  import concurrent.futures

  # The console callback runs in the scanning thread, which must acquire
  # the GIL again for calling it.
  rules = yara_x.compile(
      'import "console" '
      'rule test { strings: $a = "foo" condition: $a and console.log("hit") }')
  logs = []

  def scan(i):
    # Rules can be shared between threads, scanners can't.
    scanner = yara_x.Scanner(rules)
    scanner.console_log(logs.append)
    data = b'foo' if i % 2 == 0 else b'bar'
    return [
        len(scanner.scan(data).matching_rules)
        + len(rules.scan(data).matching_rules)
        for _ in range(100)
    ]

  with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
    results = list(pool.map(scan, range(8)))

  assert results == [[2] * 100, [0] * 100] * 4
  assert logs == ['hit'] * 400


def test_scan_buffers(tmp_path):
  import array
  import mmap

  rules = yara_x.compile('rule test { strings: $a = "foo" condition: $a }')
  scanner = yara_x.Scanner(rules)

  path = tmp_path / 'data'
  path.write_bytes(b'xxfooxx')

  class BytesSubclass(bytes):
    pass

  with path.open('rb') as f, \
      mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
    for data in [
        b'xxfooxx',
        BytesSubclass(b'xxfooxx'),
        bytearray(b'xxfooxx'),
        memoryview(b'xxfooxx'),
        memoryview(b'xxfooxx')[2:5],
        array.array('B', b'xxfooxx'),
        mm,
    ]:
      assert len(rules.scan(data).matching_rules) == 1
      assert len(scanner.scan(data).matching_rules) == 1

  for empty in [b'', bytearray(), memoryview(b'')]:
    assert len(rules.scan(empty).matching_rules) == 0
    assert len(scanner.scan(empty).matching_rules) == 0

  # Non-contiguous buffers, and buffers with items larger than one byte, are
  # not accepted.
  with pytest.raises(BufferError):
    scanner.scan(memoryview(b'xxfooxx')[::2])
  with pytest.raises(BufferError):
    scanner.scan(memoryview(b'xxfooxxx').cast('I'))
  with pytest.raises(TypeError):
    scanner.scan('foo')


def test_scan_writable_buffer_is_copied():
  # The console callback runs in the middle of the scan. Modifying the
  # bytearray from there doesn't affect the data being scanned.
  rules = yara_x.compile(
      'import "console" '
      'rule test { condition: console.log("x") and uint8(0) == 0x41 }')
  scanner = yara_x.Scanner(rules)
  data = bytearray(b'AAAA')

  def callback(_):
    data[0] = 0x42
    data.extend(b'B' * 4096)

  scanner.console_log(callback)
  assert len(scanner.scan(data).matching_rules) == 1
  assert data[0] == 0x42
