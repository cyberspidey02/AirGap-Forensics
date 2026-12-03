"""AGF1 optical rendering and new evidence preparation. No wire changes."""
from pathlib import Path
import qrcode
from qrcode.constants import ERROR_CORRECT_M
from .core import MAX_FILE, b64, pack, passport, create_transfer, frames, require
from .identity_store import validate_bundle

def identity_text(bundle):
    return 'AGF1-ID|' + b64(pack(validate_bundle(bundle)))

def prepare(sender, recipient, path, case_id, trust):
    path = Path(path)
    with path.open('rb') as stream:
        data = stream.read(MAX_FILE + 1)
    evidence = passport(sender, data, path.name, case_id)
    package = create_transfer(sender, recipient, data, evidence, [], trust)
    return package, evidence, frames(package)

def matrix(text):
    require(isinstance(text, str) and 0 < len(text) <= 4096, 'invalid QR text length')
    code = qrcode.QRCode(error_correction=ERROR_CORRECT_M, box_size=1, border=4)
    code.add_data(text, optimize=0)
    code.make(fit=True)
    return code.get_matrix()

def render_ppm(modules, target=600):
    """Integer scaling and four-module quiet zone; no image resampling."""
    n = len(modules)
    require(n > 0 and all(len(row)==n for row in modules), 'invalid QR matrix')
    scale = max(1, target // n)
    width = n * scale
    rows = []
    for row in modules:
        line = b''.join((b'\0\0\0' if bit else b'\xff\xff\xff') * scale for bit in row)
        rows.append(line * scale)
    return f'P6\n{width} {width}\n255\n'.encode('ascii') + b''.join(rows)
