module github.com/mynetz/tcg-storage-simulator

go 1.26.0

require github.com/open-source-firmware/go-tcg-storage v0.8.21

require (
	github.com/dswarbrick/smart v0.0.0-20230625164221-6fe037e2b05f // indirect
	golang.org/x/sys v0.49.0 // indirect
)

replace github.com/open-source-firmware/go-tcg-storage => github.com/mynetz/go-tcg-storage v0.0.0-20261202200911-eb59bf943537
