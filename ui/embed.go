package ui

import "embed"

//go:embed index.html styles.css app.js favicon.ico favicon-512.png favicon.svg favicon.svg
var Assets embed.FS
