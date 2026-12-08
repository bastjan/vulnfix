package main

import "golang.org/x/text/unicode/norm"

func main() {
	println(norm.NFC.String("test"))
}
