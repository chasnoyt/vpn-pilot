package ui

func beginWindowTitleSession(title string) func() {
	return beginWindowTitleSessionPlatform(title)
}
