#!/usr/bin/env python3
"""Generate branded 16:9 landscape placeholders for missing work screenshots.

Each placeholder is a lightweight SVG that reads as a website preview —
a wireframe page skeleton in the Global Cor3 palette, with the client
name and domain. Drop a real screenshot in with the matching
`work-*.jpg` name and point the card's <img src> at it.
"""
import pathlib

W, H = 1600, 900

INK    = "#0C1424"
SLATE  = "#49536A"
COBALT = "#1E4FC2"
MIST   = "#DEE5F2"
ICE    = "#EEF2FA"
WHITE  = "#FFFFFF"

FONT_SANS = ("ui-sans-serif,-apple-system,'Segoe UI',Roboto,"
             "'Helvetica Neue',Arial,sans-serif")
FONT_MONO = ("ui-monospace,'SF Mono',SFMono-Regular,Menlo,Consolas,"
             "'Liberation Mono',monospace")


def esc(s):
    return (s.replace("&", "&amp;").replace("<", "&lt;")
             .replace(">", "&gt;").replace('"', "&quot;"))


def placeholder(name, domain, accent=COBALT):
    """A wireframe page skeleton — nav, hero, content grid — plus a label."""
    n = esc(name)
    _ = domain  # shown by the card's browser bar, not repeated here
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" \
width="{W}" height="{H}" role="img" aria-label="Preview of the {n} website">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="{WHITE}"/>
      <stop offset="100%" stop-color="{ICE}"/>
    </linearGradient>
    <linearGradient id="hero" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="{accent}" stop-opacity="0.16"/>
      <stop offset="100%" stop-color="{accent}" stop-opacity="0.04"/>
    </linearGradient>
    <pattern id="dots" width="28" height="28" patternUnits="userSpaceOnUse">
      <circle cx="1.5" cy="1.5" r="1.5" fill="{SLATE}" opacity="0.10"/>
    </pattern>
  </defs>

  <rect width="{W}" height="{H}" fill="url(#bg)"/>
  <rect width="{W}" height="{H}" fill="url(#dots)"/>

  <!-- page nav -->
  <g opacity="0.55">
    <rect x="120" y="96" width="150" height="18" rx="9" fill="{INK}" opacity="0.30"/>
    <rect x="1046" y="99" width="86" height="12" rx="6" fill="{SLATE}" opacity="0.30"/>
    <rect x="1160" y="99" width="86" height="12" rx="6" fill="{SLATE}" opacity="0.30"/>
    <rect x="1274" y="90" width="206" height="30" rx="15" fill="{accent}" opacity="0.42"/>
  </g>
  <line x1="120" y1="156" x2="1480" y2="156" stroke="{MIST}" stroke-width="2"/>

  <!-- hero block -->
  <rect x="120" y="200" width="800" height="300" rx="16" fill="url(#hero)"/>
  <g opacity="0.42">
    <rect x="164" y="248" width="330" height="26" rx="13" fill="{accent}"/>
    <rect x="164" y="300" width="600" height="34" rx="17" fill="{INK}" opacity="0.55"/>
    <rect x="164" y="352" width="470" height="34" rx="17" fill="{INK}" opacity="0.35"/>
    <rect x="164" y="418" width="190" height="44" rx="22" fill="{accent}"/>
    <rect x="374" y="418" width="150" height="44" rx="22" fill="none"
          stroke="{SLATE}" stroke-width="3" opacity="0.5"/>
  </g>

  <!-- side panel -->
  <rect x="960" y="200" width="520" height="300" rx="16" fill="{WHITE}"
        stroke="{MIST}" stroke-width="2"/>
  <g opacity="0.38">
    <rect x="1000" y="240" width="200" height="16" rx="8" fill="{INK}"/>
    <rect x="1000" y="292" width="440" height="12" rx="6" fill="{SLATE}"/>
    <rect x="1000" y="326" width="400" height="12" rx="6" fill="{SLATE}"/>
    <rect x="1000" y="360" width="440" height="12" rx="6" fill="{SLATE}"/>
    <rect x="1000" y="394" width="300" height="12" rx="6" fill="{SLATE}"/>
    <rect x="1000" y="440" width="120" height="14" rx="7" fill="{accent}"/>
  </g>

  <!-- content grid -->
  <g opacity="0.5">
    <rect x="120" y="556" width="426" height="150" rx="14" fill="{WHITE}"
          stroke="{MIST}" stroke-width="2"/>
    <rect x="587" y="556" width="426" height="150" rx="14" fill="{WHITE}"
          stroke="{MIST}" stroke-width="2"/>
    <rect x="1054" y="556" width="426" height="150" rx="14" fill="{WHITE}"
          stroke="{MIST}" stroke-width="2"/>
  </g>
  <g opacity="0.30">
    <rect x="156" y="596" width="120" height="12" rx="6" fill="{accent}"/>
    <rect x="156" y="628" width="330" height="12" rx="6" fill="{SLATE}"/>
    <rect x="156" y="658" width="250" height="12" rx="6" fill="{SLATE}"/>
    <rect x="623" y="596" width="120" height="12" rx="6" fill="{accent}"/>
    <rect x="623" y="628" width="330" height="12" rx="6" fill="{SLATE}"/>
    <rect x="623" y="658" width="250" height="12" rx="6" fill="{SLATE}"/>
    <rect x="1090" y="596" width="120" height="12" rx="6" fill="{accent}"/>
    <rect x="1090" y="628" width="330" height="12" rx="6" fill="{SLATE}"/>
    <rect x="1090" y="658" width="250" height="12" rx="6" fill="{SLATE}"/>
  </g>

  <!-- label plate -->
  <rect x="120" y="760" width="1360" height="1" fill="{MIST}"/>
  <text x="120" y="822" font-family="{FONT_SANS}" font-size="42"
        font-weight="700" fill="{INK}" letter-spacing="-0.5">{n}</text>
  <text x="1480" y="818" text-anchor="end" font-family="{FONT_MONO}"
        font-size="20" fill="{accent}" letter-spacing="3">PREVIEW</text>
</svg>
'''


SITES = [
    ("work-lakeocali", "Lake O' Cali",       "locv2.vercel.app",     "#1E7FC2"),
    ("work-goducate",  "Goducate",           "goducate.vercel.app",  "#1E4FC2"),
    ("work-batangas",  "1st Batangas PMFC",  "batangas1pmfc.com",    "#16389B"),
    ("work-jade",      "Jade Salvador",      "jadesalvador.com",     "#6B3FA0"),
    ("work-mbk",       "My Brother's Keeper", "mbk-sigma.vercel.app", "#157F5F"),
    ("work-pragmax",   "Pragmax Tac",        "e-commerce",           "#0C1424"),
    ("generic",        "Global Cor3 Solutions", "in production",     "#1E4FC2"),
]

out = pathlib.Path(".")  # placeholders live next to index.html
for slug, name, domain, accent in SITES:
    p = out / f"placeholder-{slug}.svg"
    p.write_text(placeholder(name, domain, accent), encoding="utf-8")
    print(f"{p}  {p.stat().st_size / 1024:.1f} KB")
