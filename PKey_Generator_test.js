const crypto = require("crypto");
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

function getKey(w, nonce){
    // initing values for the key generation
    var temp = w;
    var inte = (Math.floor(temp / 10000) % 100) + 1;
    var sm2 = temp%100;

    // the Pipeline, generates a key, however is possible to just push through again, so we cant just 
    // use this value (this final number can be reprocessed 1 time to get the next key)
    for (var i = 0; i < (nonce*sm2); i++) {
        temp = (modMultiplication(temp, 1664525, 4294967296) + 1013904223 ) % 4294967296; // random numbers
    }
    console.log("FP: ", temp)
    // so we run a ratchet latch, no matter what this runs at the end, and is repeated so many times that its not reversible, 
    // therefore knowing the key to nonce #7 doesnt give the key to nonce #8 without the session_key
    for (var i = 0; i < (4*inte); i++) {
        temp = (modMultiplication(temp, 1890423, 5139824513) + 7661530211 ) % 5139824513; // random numbers
    }
    console.log("FR: ", temp)
    // finally we generate our Modlength, this makes it so different session_keys will have 
    // different periods making it harder to crack
    var len = (Math.floor(temp/100)%8)+3;
    var mod = 1;
    for (var i = 0; i < (len); i++) {
        mod = mod * 10;
    }

    // then we use that generated mod length to generate the final key, and return it, 
    // this is the key that is used to encrypt and decrypt the message, its symetrical, but used an RSA encrypted session_key
    var final_key = temp%mod;
    return final_key;
}

function randomInt(min, max) {
    return Math.floor(Math.random() * (max - min + 1)) + min;
}

var a = randomInt(0,10000000)
var b = randomInt(0,1000)
console.log(a)
console.log(b)
console.log(getKey(a,b))