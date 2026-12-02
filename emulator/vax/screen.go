package vax

import (
	"image"

	"renvo.dev/device/terminal"
	"renvo.dev/std/graphics"
	"renvo.dev/std/graphics/gofont"
)

// capture renders the serial terminal as the guest left it, including carriage
// returns and wrapping. Reading the console channel does not drain the display.
func capture(t *terminal.Terminal) *image.RGBA {
	const width, height = 9, 18
	img := image.NewRGBA(image.Rect(0, 0, t.Columns()*width, t.Rows()*height))
	s := graphics.NewSurfaceBuffer(img.Bounds().Dx(), img.Bounds().Dy(), img.Pix)
	font := gofont.NewMono(15)
	for row := 0; row < t.Rows(); row++ {
		for col := 0; col < t.Columns(); col++ {
			cell, _ := t.CellAt(row, col)
			fg, bg := cell.Foreground, cell.Background
			if cell.Inverse {
				fg, bg = bg, fg
			}
			x, y := graphics.Scalar(col*width), graphics.Scalar(row*height)
			s.FillRect(graphics.R(x, y, width, height), bg)
			if cell.Character > ' ' {
				s.DrawText(font, graphics.Point{X: x, Y: y + height - 4}, string(rune(cell.Character)), fg)
			}
		}
	}
	return img
}
