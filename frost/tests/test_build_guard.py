"""Exercise build.rs flag guard directly; this does not attest a compiled backend."""
from pathlib import Path
import os
import subprocess
import tempfile

root = Path(__file__).resolve().parent.parent
with tempfile.TemporaryDirectory() as tmp:
    binary = Path(tmp) / 'build-guard'
    subprocess.run(['rustc', str(root / 'build.rs'), '-o', str(binary)], check=True)
    for label, flags, ok in [
        ('serial', ['--cfg', 'curve25519_dalek_backend="serial"'], True),
        ('missing', None, False),
        ('avx512', ['--cfg', 'curve25519_dalek_backend="avx512"'], False),
        ('conflicting', ['--cfg', 'curve25519_dalek_backend="serial"', '--cfg', 'curve25519_dalek_backend="avx512"'], False),
    ]:
        env = os.environ.copy()
        if flags is None:
            env.pop('CARGO_ENCODED_RUSTFLAGS', None)
        else:
            env['CARGO_ENCODED_RUSTFLAGS'] = '\x1f'.join(flags)
        result = subprocess.run([str(binary)], env=env, capture_output=True, text=True)
        assert (result.returncode == 0) == ok, f'{label}: {result.stderr}'
        print(f'{label}: {"accepted" if ok else "rejected"}')
