package main

// reseedPubKeys - публичные ключи ed25519 (hex, по 64 символа), которыми подписаны списки ресида. Получить ключ: kitezh reseed keygen.
// Пока список пуст, ресид отказывается принимать что угодно.
var reseedPubKeys = []string{
	"dc83c28e678bee37d9ccca03198c6dcae4b435a07b5cec9bba3b001c853c0b36",
}

// reseedSources - откуда качать подписанный список (только https://...).
// Пусто - стандартных источников нет, в панели можно указать URL или файл руками.
var reseedSources = []string{
	"https://marplatoon.github.io/kitezh-reseed/reseed.txt",
}
