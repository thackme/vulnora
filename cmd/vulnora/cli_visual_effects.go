package main

import (
	"fmt"
	"io"
	"math/rand"
	"strings"
	"time"
)

// Additional launch animations for the VULNORA wordmark. Each effect is a pure
// frame generator (so it can be tested without a terminal) plus a frame delay;
// cliPlayWordmarkEffect draws the frames. Like the original styles, every
// effect settles on the static per-row electric-cyan gradient, which
// cliAnimateWordmark's deferred final draw guarantees.

const (
	cliEffectMatrixRain = iota
	cliEffectDecrypt
	cliEffectDoomFire
	cliEffectRadarSweep
	cliEffectWarp
	cliEffectAssemble
	cliEffectCount
)

// cliEffectGlyphs is the noise alphabet: uppercase, digits and symbols, all
// single-width ASCII so noise frames never shift the logo's columns.
const cliEffectGlyphs = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789#$%&*+=<>?/\\|@!"

const (
	cliFxDim    = "\x1b[38;5;238m"
	cliFxNoise  = "\x1b[38;5;30m"
	cliFxTrail  = "\x1b[38;5;37m"
	cliFxHead   = "\x1b[1;97m"
	cliFxGlow   = "\x1b[1;38;2;190;250;255m"
	cliFxStar   = "\x1b[38;5;250m"
	cliFxStreak = "\x1b[38;5;117m"
)

// cliFirePalette runs from dark red through orange, amber and pale yellow to white.
var cliFirePalette = []string{
	"\x1b[38;2;120;16;8m",
	"\x1b[38;2;200;48;12m",
	"\x1b[1;38;2;255;120;20m",
	"\x1b[1;38;2;255;186;40m",
	"\x1b[1;38;2;255;236;150m",
	"\x1b[1;38;2;255;255;255m",
}

type cliFxCell struct {
	r     rune
	color string
}

type cliFxFrame [][]cliFxCell

// cliFxGrid returns the logo as a rectangular rune grid (rows padded with spaces).
func cliFxGrid() [][]rune {
	rows := strings.Split(cliLogo, "\n")
	width := 0
	for _, r := range rows {
		if n := len([]rune(r)); n > width {
			width = n
		}
	}
	grid := make([][]rune, len(rows))
	for i, r := range rows {
		line := []rune(r)
		for len(line) < width {
			line = append(line, ' ')
		}
		grid[i] = line
	}
	return grid
}

func cliFxBlank(h, w int) cliFxFrame {
	f := make(cliFxFrame, h)
	for y := range f {
		f[y] = make([]cliFxCell, w)
		for x := range f[y] {
			f[y][x] = cliFxCell{r: ' '}
		}
	}
	return f
}

func cliFxGlyph(rng *rand.Rand) rune {
	return rune(cliEffectGlyphs[rng.Intn(len(cliEffectGlyphs))])
}

// cliFxLogoCell is a cell showing its true logo character in the settled colour.
func cliFxLogoCell(grid [][]rune, y, x int) cliFxCell {
	return cliFxCell{r: grid[y][x], color: cliWordmarkColor(y)}
}

// cliFxSettled is the clean, fully resolved logo frame.
func cliFxSettled(grid [][]rune) cliFxFrame {
	f := cliFxBlank(len(grid), len(grid[0]))
	for y := range grid {
		for x := range grid[y] {
			f[y][x] = cliFxLogoCell(grid, y, x)
		}
	}
	return f
}

// cliWordmarkEffectFrames builds every frame for one effect. The last frame is
// always the clean logo.
func cliWordmarkEffectFrames(effect int, rng *rand.Rand) ([]cliFxFrame, time.Duration) {
	grid := cliFxGrid()
	h, w := len(grid), len(grid[0])
	var frames []cliFxFrame
	delay := 60 * time.Millisecond

	switch effect {
	case cliEffectMatrixRain:
		// Each column rains glyphs; each cell resolves to its logo character at
		// a random frame, until every cell has settled.
		const total = 26
		settle := make([][]int, h)
		for y := range settle {
			settle[y] = make([]int, w)
			for x := range settle[y] {
				settle[y][x] = 3 + rng.Intn(total-4)
			}
		}
		offset := make([]int, w)
		speed := make([]int, w)
		for x := range offset {
			offset[x] = rng.Intn(h + 6)
			speed[x] = 1 + rng.Intn(2)
		}
		for t := 0; t < total; t++ {
			f := cliFxBlank(h, w)
			for x := 0; x < w; x++ {
				head := (offset[x]+t*speed[x])%(h+6) - 3
				for y := 0; y < h; y++ {
					switch {
					case t >= settle[y][x]:
						f[y][x] = cliFxLogoCell(grid, y, x)
					case y == head:
						f[y][x] = cliFxCell{r: cliFxGlyph(rng), color: cliFxHead}
					case y < head && y >= head-3:
						f[y][x] = cliFxCell{r: cliFxGlyph(rng), color: cliFxTrail}
					}
				}
			}
			frames = append(frames, f)
		}
		delay = 55 * time.Millisecond

	case cliEffectDecrypt:
		// Every non-space character starts scrambled; over ~20 frames each has an
		// increasing chance of locking to its true value.
		const total = 20
		locked := make([][]bool, h)
		for y := range locked {
			locked[y] = make([]bool, w)
		}
		for t := 1; t <= total; t++ {
			p := float64(t) / total
			f := cliFxBlank(h, w)
			for y := 0; y < h; y++ {
				for x := 0; x < w; x++ {
					if grid[y][x] == ' ' {
						continue
					}
					if !locked[y][x] && (t == total || rng.Float64() < p*p) {
						locked[y][x] = true
					}
					if locked[y][x] {
						f[y][x] = cliFxLogoCell(grid, y, x)
					} else {
						f[y][x] = cliFxCell{r: cliFxGlyph(rng), color: cliFxNoise}
					}
				}
			}
			frames = append(frames, f)
		}
		delay = 60 * time.Millisecond

	case cliEffectDoomFire:
		// Letters ignite from the bottom row upward and flicker through the fire
		// palette as they heat up, then cool to electric cyan.
		ignite := make([][]int, h)
		last := 0
		for y := range ignite {
			ignite[y] = make([]int, w)
			for x := range ignite[y] {
				ignite[y][x] = (h-1-y)*2 + rng.Intn(3)
				if ignite[y][x] > last {
					last = ignite[y][x]
				}
			}
		}
		top := len(cliFirePalette) - 1
		for t := 0; t <= last+top+2; t++ {
			f := cliFxBlank(h, w)
			for y := 0; y < h; y++ {
				for x := 0; x < w; x++ {
					age := t - ignite[y][x]
					if grid[y][x] == ' ' || age < 0 {
						continue
					}
					heat := age + rng.Intn(3) - 1
					if heat < 0 {
						heat = 0
					}
					if heat > top {
						heat = top
					}
					f[y][x] = cliFxCell{r: grid[y][x], color: cliFirePalette[heat]}
				}
			}
			frames = append(frames, f)
		}
		delay = 65 * time.Millisecond

	case cliEffectRadarSweep:
		// A bright sweep bar moves left to right; passed columns are lit cyan,
		// columns ahead show faint noise.
		for bar := -1; bar <= w+2; bar += 2 {
			f := cliFxBlank(h, w)
			for y := 0; y < h; y++ {
				for x := 0; x < w; x++ {
					switch {
					case x < bar-1:
						f[y][x] = cliFxLogoCell(grid, y, x)
					case x == bar-1 || x == bar:
						r := grid[y][x]
						if r == ' ' {
							r = '│'
						}
						f[y][x] = cliFxCell{r: r, color: cliFxHead}
					case x == bar+1:
						r := grid[y][x]
						if r == ' ' {
							r = '░'
						}
						f[y][x] = cliFxCell{r: r, color: cliFxGlow}
					default:
						if rng.Intn(4) == 0 {
							f[y][x] = cliFxCell{r: cliFxGlyph(rng), color: cliFxDim}
						}
					}
				}
			}
			frames = append(frames, f)
		}
		delay = 40 * time.Millisecond

	case cliEffectWarp:
		// Streaking stars drift outward from the centre, then the logo is
		// revealed column by column from the centre outward.
		type star struct{ x, y, v float64 }
		cx := float64(w) / 2
		stars := make([]star, 34)
		for i := range stars {
			stars[i] = star{x: float64(rng.Intn(w)), y: float64(rng.Intn(h)), v: 0.5 + rng.Float64()*2.5}
		}
		for t := 0; t < 13; t++ {
			f := cliFxBlank(h, w)
			for i := range stars {
				s := &stars[i]
				dir := 1.0
				if s.x < cx {
					dir = -1
				}
				s.x += dir * s.v * (1 + float64(t)/6)
				if s.x < 0 || s.x >= float64(w) {
					*s = star{x: cx + float64(rng.Intn(9)-4), y: float64(rng.Intn(h)), v: 0.5 + rng.Float64()*2.5}
				}
				x, y := int(s.x), int(s.y)
				if x < 0 || x >= w {
					continue
				}
				if s.v*(1+float64(t)/6) > 2.2 {
					f[y][x] = cliFxCell{r: '-', color: cliFxStreak}
				} else {
					f[y][x] = cliFxCell{r: '·', color: cliFxStar}
				}
			}
			frames = append(frames, f)
		}
		center := w / 2
		for radius := 2; ; radius += 4 {
			f := cliFxBlank(h, w)
			for y := 0; y < h; y++ {
				for x := 0; x < w; x++ {
					d := x - center
					if d < 0 {
						d = -d
					}
					if d < radius {
						f[y][x] = cliFxLogoCell(grid, y, x)
					} else if d == radius && grid[y][x] != ' ' {
						f[y][x] = cliFxCell{r: grid[y][x], color: cliFxHead}
					}
				}
			}
			frames = append(frames, f)
			if radius > center+1 && radius > w-center {
				break
			}
		}
		delay = 50 * time.Millisecond

	case cliEffectAssemble:
		// Each non-space cell lands at a random frame, announced by an incoming
		// dot one beat before it locks into place.
		const total = 24
		arrive := make([][]int, h)
		for y := range arrive {
			arrive[y] = make([]int, w)
			for x := range arrive[y] {
				arrive[y][x] = 1 + rng.Intn(total-1)
			}
		}
		for t := 0; t <= total; t++ {
			f := cliFxBlank(h, w)
			for y := 0; y < h; y++ {
				for x := 0; x < w; x++ {
					if grid[y][x] == ' ' {
						continue
					}
					switch {
					case t >= arrive[y][x]:
						f[y][x] = cliFxLogoCell(grid, y, x)
					case t == arrive[y][x]-1:
						f[y][x] = cliFxCell{r: '·', color: cliFxGlow}
					}
				}
			}
			frames = append(frames, f)
		}
		delay = 45 * time.Millisecond
	}

	frames = append(frames, cliFxSettled(grid))
	return frames, delay
}

// cliRenderFxFrame writes one frame from the top-left of the screen. Every row
// is drawn at full logo width so leftover noise is always overwritten.
func cliRenderFxFrame(out io.Writer, f cliFxFrame) {
	var b strings.Builder
	b.WriteString("\x1b[H")
	for _, row := range f {
		current := ""
		for _, c := range row {
			color := c.color
			if c.r == ' ' {
				color = current // spaces need no colour change
			}
			if color != current {
				if color == "" {
					b.WriteString("\x1b[0m")
				} else {
					b.WriteString("\x1b[0m")
					b.WriteString(color)
				}
				current = color
			}
			b.WriteRune(c.r)
		}
		b.WriteString("\x1b[0m\n")
	}
	fmt.Fprint(out, b.String())
}

// cliPlayWordmarkEffect plays one of the additional effects on the terminal.
func cliPlayWordmarkEffect(out io.Writer, effect int) {
	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
	frames, delay := cliWordmarkEffectFrames(effect, rng)
	for _, f := range frames {
		cliRenderFxFrame(out, f)
		time.Sleep(delay)
	}
}
