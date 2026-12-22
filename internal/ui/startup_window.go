package ui

const (
	startupWindowWidth  = defaultWidth
	startupWindowHeight = defaultHeight
)

// PrepareStartupWindow asks the host terminal for a comfortable initial size.
// Not every terminal allows an application to resize its tab/window, so all
// platform implementations are best-effort and intentionally non-fatal.
func PrepareStartupWindow() {
	prepareStartupWindow(startupWindowWidth, startupWindowHeight)
}
