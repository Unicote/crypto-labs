# Лабораторные работы в рамках курса "Основы криптографии" <img src="https://emojipedia.org/_next/image?url=https%3A%2F%2Fis.zobj.net%2Fimage-server%2Fv1%2Fimages%3Fr%3DsUG_0KArJ1laMDt-mOX5bPffx4xJOAQxDNxwbE5K0FPMNNWhvLxz9bY79jBP7W_NOMsVlihF10S6Ldq0og7HaVa2ybtJZX8-eN-qFTaSV9BuhZNUS3zAG3uOX7ZM_jAD9MjN-lJDC9IRodv3CHXX8pRhpqdX0Wmem7wo6igEPo4iJRGFBW4orfIn1pf5BuBpUcDYAnz6rbzlMIawgLJiTAU36Lq5bPjR0g2A3EYzlp7R7wra0p5DQ_M5A4I&w=256&q=75" alt="six-seven" height="32">
### Язык программирования: Go

# Лабораторные работы
| ЛР                                   | Решение                                                                 | Тесты                                                                                                                       |
|--------------------------------------|-------------------------------------------------------------------------|-----------------------------------------------------------------------------------------------------------------------------|
| 1 (DES, DEAL)    | [des.go](algorithms/des/des.go), [deal.go](algorithms/deal/deal.go)   | [des_test.go](tests/des_test.go), [deal_test.go](tests/deal_test.go)    |
| 2 (RSA)                              | [numtheory](internal/numtheory), [primality](internal/primality), [rsa.go](algorithms/rsa/rsa.go), [wiener.go](attacks/wiener/wiener.go) | [numtheory_test.go](tests/numtheory_test.go), [primality_test.go](tests/primality_test.go), [rsa_test.go](tests/rsa_test.go) |
| 3 (Rijndael) | [gf256](internal/gf256), [rijndael](algorithms/rijndael) | [gf256_test.go](tests/gf256_test.go), [rijndael_test.go](tests/rijndael_test.go) |
| 4 (Diffie–Hellman) | [primitive_roots.go](internal/numtheory/primitive_roots.go), [diffiehellman.go](algorithms/diffiehellman/diffiehellman.go), [dh_demo.go](dh_demo.go) | [primitive_roots_test.go](tests/primitive_roots_test.go), [diffiehellman_test.go](tests/diffiehellman_test.go) |

Запуск:
```
go run . -alg DES -encrypt -mode CBC -pad Zeros
go run . -alg DES -decrypt -mode CBC -pad Zeros
```

```
go run . -alg Rijndael -encrypt -mode CBC -pad PKCS7
go run . -alg Rijndael -decrypt -mode CBC -pad PKCS7
```

```
go run . -dh -alg Rijndael
```
