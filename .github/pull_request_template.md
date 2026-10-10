## Summary

<!-- What does this change and why? Link the issue if there is one. -->

## Type

- [ ] Bug fix
- [ ] Security fix
- [ ] Cloud / identity capability
- [ ] Documentation
- [ ] Tests / CI

## Checklist

- [ ] `python -m pytest tests/` passes
- [ ] Bug fixes include a regression test
- [ ] No code path writes under an evidence directory (output paths go through `Case.guard_output` in `valkyrie-ir` and `denylist.check_write_path` in the MCP server)
- [ ] Failures surface as errors, never as empty "success" results; filters run before truncation
- [ ] Docs and prompts describe what the code actually does
- [ ] `CHANGELOG.md` updated under *Unreleased*
- [ ] No real case data, credentials or tenant identifiers included

## Testing

<!-- How was this verified? Include tool versions or datasets used. -->
