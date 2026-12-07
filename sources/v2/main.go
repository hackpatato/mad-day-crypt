package main

import "fmt"

func main() {
	fmt.Println("welcome mad day crypt v2 \nMade by hack patato")
	fmt.Println("İf you want encrypt press 1")
	fmt.Println("if you want decrypt press 2")
	var crypts int

	fmt.Scanln(&crypts)
	if crypts == 1 {
		fmt.Println("Using encrypt")
		encrypts()
	}
	if crypts == 2 {
		fmt.Println("Using Decrypt")
		decryptInteractive()
	}
	if crypts != 1 && crypts != 2 {
		fmt.Println(" you can only press 1 or 2")
		return // ı know this is wrong use of if else.
	}
	
}
//AI was used in some parts of the code and visual generation. I am not a mathematician; I am a software developer.