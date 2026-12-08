"""Generate windows/AppIcon.ico from macos/AppIcon.png with a macOS-style squircle mask."""
import sys
from pathlib import Path
from PIL import Image, ImageDraw


def make_ico(src: Path, dest: Path):
    img = Image.open(src).convert("RGBA").resize((1024, 1024), Image.Resampling.LANCZOS)
    mask = Image.new("L", (1024, 1024), 0)
    draw = ImageDraw.Draw(mask)
    draw.rounded_rectangle((36, 36, 988, 988), radius=216, fill=255)
    out = Image.new("RGBA", (1024, 1024), (0, 0, 0, 0))
    out.paste(img, (0, 0), mask)
    sizes = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
    dest.parent.mkdir(parents=True, exist_ok=True)
    out.save(dest, format="ICO", sizes=sizes)
    print(f"Generated {dest} ({dest.stat().st_size} bytes)")


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    src_path = Path(sys.argv[1]) if len(sys.argv) > 1 else root / "macos" / "AppIcon.png"
    out_path = Path(sys.argv[2]) if len(sys.argv) > 2 else root / "windows" / "AppIcon.ico"
    make_ico(src_path, out_path)
