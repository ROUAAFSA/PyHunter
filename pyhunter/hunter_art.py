"""The PyHunter hunter: full-size ASCII art plus a density-based shrinker for the menu banner."""
from __future__ import annotations

FULL = r"""
          .    ......  ..
     .=%+:... .   .....::+%:
     --            .:.-..-.-+
     .=           ...-.::...#
     .=.           .:.=.:...#
     :+====--::.... .... ...+
   .-*...       .:..: ...:.::#..
 .:#..          ..:: :..-..:.:*-
.*:.......... ...:..:..-....-..*=.
....%......................*+.....
   .%                      .#
   .%.                     .@
   .@..                    .#                                           ..
    --                     *+                                         .+:.=+.
    .%:.                ..:%-----::::::::::............................+.-.*..
     .#=              .:#= . ... .   .  .....   ..........::::::-----=======-+%.
      .-%:.          -%-.                                                    .%:
       ..:#%+:....-+#..    .  .                                              :%.
      ........  .:%.  ...- ..-..-:::::-----=====++++++++++******************+#:
   .*+-.......:*#.  . :.:.-#*=--**.-.:.-.:..-.:.-.:..:..-..:..+*            .
 .==        .-#.  ..:.+:#+.      .#:... -..-.:.=.-..=::+--===+#.
 .*:  .   .-#.. . - :.%- .       .*:..::::::-#:......:%........
 -*.:     .#  : :.= *=          .@=       .%=       :#.
.##....    .#:..=.:#.         .:#......:-#+..      =#.
.#*-..:.    .-+.:*-.         .=*:::.....          +*.
 #:#.=...     .**..         .++:. ..... . .:.  ..*=
 #.-#..:      -.           .*:*::.=.......:.=.=.%:
 #. +--....               .#:.@-.:.:..-.:..*.-#+.
 #. .*=:.:...           .:%...@+-:-..-..::+*#-
 #.  .++...-...         -#.:.:@:...::::::....
 %.   .-%.:.:.:       .*=:..:.@:
 %.     .%-::..:.-...:%. .-.:.@:
 %.       -#-.:.:.--%-  ...-.:@:
 %         ..+####=.    ..:.:.@:
 %                      ..:..:@:
 %                      .- :..@:
 %                       .-.:.@:
 %                     .:..:..@:
.%                      .= .:.@:
.%                     .:.=.:.%:
.%                     ..:.=. *:
.#.                    :.:..: ::
                        .. .
"""

RAMP = " .:-=+*#%@"  # light to dark
_DENSITY = {c: i for i, c in enumerate(RAMP)}


def full_art() -> list[str]:
    return [l for l in FULL.strip("\n").splitlines()]


def shrink(lines: list[str], fx: int = 2, fy: int = 2, gain: float = 1.7) -> list[str]:
    """Average fx x fy blocks of characters by their darkness, then map back to the ramp.

    gain > 1 keeps thin outlines visible after averaging.
    """
    width = max(len(l) for l in lines)
    grid = [l.ljust(width) for l in lines]
    top = len(RAMP) - 1
    out = []
    for y in range(0, len(grid), fy):
        row = []
        for x in range(0, width, fx):
            cells = [_DENSITY.get(grid[yy][xx], top // 2)
                     for yy in range(y, min(y + fy, len(grid)))
                     for xx in range(x, min(x + fx, width))]
            level = min(top, round(sum(cells) / len(cells) * gain))
            row.append(RAMP[level])
        out.append("".join(row).rstrip())
    while out and not out[-1].strip():
        out.pop()
    return out


def compact_art() -> list[str]:
    """Half-size version used next to the logo."""
    return shrink(full_art(), 2, 2)
