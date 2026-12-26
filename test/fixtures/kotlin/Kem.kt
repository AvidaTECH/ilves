package demo

import javax.crypto.KEM

fun agree(): List<KEM> = listOf(
    KEM.getInstance("DHKEM"), // expect: ECDH key-exchange
    KEM.getInstance("ML-KEM"),
)
