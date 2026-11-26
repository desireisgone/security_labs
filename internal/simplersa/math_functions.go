package simplersa

func nextPrime(start int) int {
	for candidate := start; candidate <= maxPrimeStart+32; candidate++ {
		if isPrime(candidate) {
			return candidate
		}
	}
	return 0
}

func isPrime(n int) bool {
	if n < 2 {
		return false
	}
	if n == 2 {
		return true
	}
	if n%2 == 0 {
		return false
	}
	for divisor := 3; divisor*divisor <= n; divisor += 2 {
		if n%divisor == 0 {
			return false
		}
	}
	return true
}

func gcd(a, b int) int {
	for b != 0 {
		a, b = b, a%b
	}
	return a
}

func modPow(base, exponent, modulus int) int {
	if modulus == 1 {
		return 0
	}
	result := 1
	base %= modulus
	for exponent > 0 {
		if exponent&1 == 1 {
			result = (result * base) % modulus
		}
		base = (base * base) % modulus
		exponent >>= 1
	}
	return result
}
