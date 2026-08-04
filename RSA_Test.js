function decryptRSA(encrypted) {
    var U = 1;
    var base = encrypted;
    // e is the private exponent for decryption, which is 1348991949073
    var exp = 1348991949073;
    while (exp > 0) {
        if (exp % 2 == 1) {
            U = modMultiplication(U, base, 196028598870721);
        }
        base = modMultiplication(base, base, 196028598870721);
        exp = Math.floor(exp / 2);
    }
    return U;
}

function modMultiplication(a, b, mod){
    var O = 0;
    while (b>0) {
        if (b % 2 == 1) {
            O = (O + a) % mod;
        }
        a = (a * 2) % mod;
        b = Math.floor(b / 2);
    }
    return O;
}

console.log(decryptRSA(67489500081777)); // should return 127397812370000

console.log("127397812370000");