package main

//go:noinline
func Probe(a []int, i int) int { return a[i] * 3 }

func main() { println(Probe([]int{1, 2, 3}, 1)) }
