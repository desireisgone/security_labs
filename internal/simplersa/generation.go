package simplersa

import (
	"errors"
	"fmt"
	"math/rand"
)

func generateKeys() (PublicKey, PrivateKey, error) {
	start, err := randomBetween(minPrimeStart, maxPrimeStart)
	if err != nil {
		return PublicKey{}, PrivateKey{}, fmt.Errorf("ошибка генерации начального числа: %w", err)
	}

	p := nextPrime(start)
	q := nextPrime(p + 1)
	if p == 0 || q == 0 {
		return PublicKey{}, PrivateKey{}, errors.New("не удалось найти пару простых чисел")
	}

	n := p * q
	phi := (p - 1) * (q - 1)

	var e int
	for attempts := 0; attempts < 100_000; attempts++ {
		candidate, err := randomBetween(2, phi-2)
		if err != nil {
			return PublicKey{}, PrivateKey{}, err
		}
		if gcd(candidate, phi) == 1 {
			e = candidate
			break
		}
	}
	if e == 0 {
		return PublicKey{}, PrivateKey{}, errors.New("не удалось подобрать открытую экспоненту e")
	}

	var d int
	for candidate := 2; candidate < phi; candidate++ {
		if (e*candidate)%phi == 1 {
			d = candidate
			break
		}
	}
	if d == 0 {
		return PublicKey{}, PrivateKey{}, errors.New("не удалось подобрать секретную экспоненту d")
	}

	return PublicKey{N: n, E: e}, PrivateKey{N: n, D: d}, nil
}

func randomBetween(min, max int) (int, error) {
	if min > max {
		return 0, errors.New("неверный диапазон случайных чисел")
	}
	return min + rand.Intn(max-min+1), nil
}
