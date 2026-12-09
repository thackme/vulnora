package main

import (
	"bytes"
	"math/rand"
	"regexp"
	"strings"
	"testing"
	"time"
)

var cliFxANSI = regexp.MustCompile("\x1b\\[[0-9;?]*[A-Za-z]")

func cliFxText(f cliFxFrame) string {
	var b strings.Builder
	for _, row := range f {
		for _, c := range row {
			b.WriteRune(c.r)
		}
		b.WriteByte('\n')
	}
	return b.String()
}

func TestCLIWordmarkEffectsSettleOnLogo(t *testing.T) {
	grid := cliFxGrid()
	want := cliFxText(cliFxSettled(grid))
	for effect := 0; effect < cliEffectCount; effect++ {
		for seed := int64(1); seed <= 5; seed++ {
			frames, delay := cliWordmarkEffectFrames(effect, rand.New(rand.NewSource(seed)))
			if len(frames) < 10 {
				t.Fatalf("effect %d: only %d frames", effect, len(frames))
			}
			if delay < 40*time.Millisecond || delay > 90*time.Millisecond {
				t.Fatalf("effect %d: delay %v outside 40-90ms", effect, delay)
			}
			for i, f := range frames {
				if len(f) != len(grid) {
					t.Fatalf("effect %d frame %d: %d rows", effect, i, len(f))
				}
				for y := range f {
					if len(f[y]) != len(grid[y]) {
						t.Fatalf("effect %d frame %d row %d: width %d", effect, i, y, len(f[y]))
					}
				}
			}
			// The last generated frame before the forced settle must already
			// be the full logo for effects that resolve cell by cell.
			last := frames[len(frames)-1]
			if got := cliFxText(last); got != want {
				t.Fatalf("effect %d does not settle on the logo", effect)
			}
			for y, row := range last {
				for _, c := range row {
					if c.color != cliWordmarkColor(y) {
						t.Fatalf("effect %d final frame not in the wordmark gradient", effect)
					}
				}
			}
			if cliFxText(frames[0]) == want {
				t.Fatalf("effect %d starts already settled", effect)
			}
		}
	}
}

func TestCLIWordmarkEffectsFullyResolveBeforeSettle(t *testing.T) {
	want := cliFxText(cliFxSettled(cliFxGrid()))
	for _, effect := range []int{cliEffectMatrixRain, cliEffectDecrypt, cliEffectAssemble, cliEffectRadarSweep, cliEffectWarp} {
		frames, _ := cliWordmarkEffectFrames(effect, rand.New(rand.NewSource(7)))
		if got := cliFxText(frames[len(frames)-2]); got != want {
			t.Fatalf("effect %d: frame before settle is not the resolved logo:\n%s", effect, got)
		}
	}
}

func TestCLIWordmarkEffectNoiseUsesSingleWidthGlyphs(t *testing.T) {
	for _, r := range cliEffectGlyphs {
		if r > 127 {
			t.Fatalf("noise glyph %q is not ASCII", r)
		}
	}
	rng := rand.New(rand.NewSource(3))
	frames, _ := cliWordmarkEffectFrames(cliEffectDecrypt, rng)
	if !strings.ContainsAny(cliFxText(frames[0]), cliEffectGlyphs) {
		t.Fatal("decrypt effect should start with noise glyphs")
	}
}

func TestCLIRenderFxFrameKeepsRowWidth(t *testing.T) {
	frames, _ := cliWordmarkEffectFrames(cliEffectRadarSweep, rand.New(rand.NewSource(1)))
	var out bytes.Buffer
	cliRenderFxFrame(&out, frames[5])
	plain := cliFxANSI.ReplaceAllString(out.String(), "")
	lines := strings.Split(strings.TrimSuffix(plain, "\n"), "\n")
	grid := cliFxGrid()
	if len(lines) != len(grid) {
		t.Fatalf("rendered %d lines, want %d", len(lines), len(grid))
	}
	for i, l := range lines {
		if len([]rune(l)) != len(grid[i]) {
			t.Fatalf("line %d width %d, want %d", i, len([]rune(l)), len(grid[i]))
		}
	}
}

func TestCLILaunchStyleOverride(t *testing.T) {
	if len(cliLaunchStyleNames) != 4+cliEffectCount {
		t.Fatalf("style names %d, want %d", len(cliLaunchStyleNames), 4+cliEffectCount)
	}
	for i, name := range cliLaunchStyleNames {
		t.Setenv("VULNORA_ANIMATION", name)
		if got := cliLaunchStyle(); got != i {
			t.Fatalf("%s -> %d, want %d", name, got, i)
		}
	}
	t.Setenv("VULNORA_ANIMATION", "7")
	if got := cliLaunchStyle(); got != 7 {
		t.Fatalf("numeric override -> %d", got)
	}
}
