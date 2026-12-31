# Default Security Rules

`default_settings/` contains lightweight, ready-to-use taint and entry-point rules for mainstream languages (`python`, `javascript`, `typescript`, `java`, `go`, `php`, `ruby`, `rust`, `c`, `cpp`).

Historical CVE benchmark rules (including `source_from_code.yaml` and `sink_from_code.yaml`) have been moved to `benchmark_settings/cve_benchmarks/` and can still be used via:

```bash
lian run --default-settings benchmark_settings/cve_benchmarks <path>
```

## Adding Project-Specific Rules

Put your own YAML files (`source.yaml`, `sink.yaml`, `propagation.yaml`, `entry.yaml`) in a folder and layer them on top of the built-in rules with `--rules` (alias for `--additional-settings`):

```bash
lian run --rules ./my_rules <path_to_code>
```

Minimal example:

```yaml
# my_rules/source.yaml
- lang: python
  rules:
    - operation: call_stmt
      name: get_user_input

# my_rules/sink.yaml
- lang: python
  rules:
    - operation: object_call_stmt
      name: db.raw_query
      target: ["%arg0"]
      vuln_type: sql_injection

# my_rules/propagation.yaml
- lang: python
  rules:
    - operation: call_stmt
      name: sanitize_sql
      unset: true
```

Common `operation` values:
- `call_stmt`: bare function call, e.g. `input()`, `eval(x)`
- `object_call_stmt`: dotted/method call, e.g. `os.system(x)`, `cursor.execute(q)`
- `field_read`: property access, e.g. `req.query`, `sys.argv`
