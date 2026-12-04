# Optional TestPyPI and PyPI release

Publish only after the false-positive cleanup. Confirm name availability or ownership on each index, use a clean release checkout, and start with an empty `dist` directory.

```powershell
python -m pip install build twine
python -m build
python -m twine check dist/*
python -m twine upload --repository testpypi dist/*
```

Use a TestPyPI-scoped token at the password prompt with username `__token__`. Verify the TestPyPI files and hashes against the local build. Use the production token for `python -m twine upload dist/*` only after verification.

For automated releases, configure a trusted publisher separately on each index and use its short-lived credentials. [TestPyPI guide](https://packaging.python.org/en/latest/guides/using-testpypi/) · [Trusted publishing](https://docs.pypi.org/trusted-publishers/)
