const crypto = require("crypto");
const WebSocket = require("ws");

/*
PubM = 196028598870721

PUBLIC KEY
PUE = 65537

PRIVATE KEY
PrivE = XXXXXXXXXXXXXXXXXX
*/
const wss = new WebSocket.Server({ port: 8080 });
var total_messages_sent = 0
var total_messages_failed = 0
var total_messages_recieved = 0


const clientID = new Map ();
const lasttime = new Map();
const lastmsg = new Map();
const msgcount = new Map();
const prevmessages = new Map();
const downstream_key = new Map();
const session = new Map();
const session_key = new Map();
const packet_ID = new Map();


const PORTS = {
    TENNIS: 1,
    ECHO: 2,
    LOG: 3,
    FILE_UPLOAD: 4,
    FILE_DOWNLOAD: 5
};
const alphanum = "abcdefghijklmnopqrstuvwxyz1234567890/.,\"':-={}[]";
const alphanum2 = "abcdefghijklmnopqrstuvwxyz0123456789 !?.,";


console.log("Opening WebSocket server on ws://localhost:8080...");

function randomInt(min, max) {
    return Math.floor(Math.random() * (max - min + 1)) + min;
}

setInterval(() => {
    if (clientID.size === 0) return;
    checkClients();
}, 60000);


function checkClients() {
    for (const [id, ws] of clientID.entries()) {
        if (ws.readyState !== WebSocket.OPEN) {
            del(ws)
            console.log("Disconnected client due to inactivity: ", id);
        }
        if (lasttime.has(id) && Date.now() - lasttime.get(id) > 200000) {
            del(ws)
            console.log("Disconnected client due to inactivity: ", id);
        }
    }
}


wss.on("connection", (ws) => {
    // on connection, generate a unique ID for the client and store it in the clientID map
    const id = crypto.randomUUID();
    ws.id = id;
    clientID.set(id, ws);
    lasttime.set(id, Date.now());
    lastmsg.set(id, null);
    session.set(id, null);
    msgcount.set(id, 0);
    prevmessages.set(id, []);
    session_key.set(id, 0);
    packet_ID.set(id, randomInt(55,1000));
    console.log("New connection: ", id);
    send(ws, "{\"port\":\"tennis\",\"payload\":\"pong\"}");

    //on new message, store in db, and process the message
    ws.on("message", (msg) => {
        lastmsg.set(ws.id, msg);
        lasttime.set(ws.id, Date.now());
        processMessage(ws, msg.toString());
    });

    //on close, remove from client maps
    ws.on("close", () => {
        del(ws)
        console.log("Disconnected client due to request: ", id);
    });
});


function del(ws){
        clientID.delete(ws.id);
        lasttime.delete(ws.id);
        lastmsg.delete(ws.id);
        prevmessages.delete(ws.id);
        msgcount.delete(ws.id);
        session.delete(ws.id);
        session_key.delete(ws.id);
        packet_ID.delete(ws.id);
}


function processMessage(ws, msg) {
    total_messages_recieved++;
    if (prevmessages.get(ws.id).length > 0) {
        let d = JSON.parse(msg.toString());
        try{
            msg = decrypt(d.r, getKey(ws, d.p)); // {"p":31,"r":"1389712398712789371829871234"}
        }catch (e){
            console.log("Packet Dec Key error:", e);
            return;
        }
        console.log("Received message from client {", ws.id.toString().substring(0, 4), "...}  :  \"", msg, "\"");
        prevmessages.get(ws.id).push(msg);
        let data;
        try {
            data = JSON.parse(msg.toString());
                try {
                    let response = parse(ws, data);
                    try{
                    downstream_key.set(ws.id, getKey(packet_ID));
                        try {
                            encrypt(response, downstream_key.get(ws.id));
                                try {
                                    send(ws, packet_ID, response);
                                    packet_ID += 12;
                                    return;
                                } catch (e) {
                                    console.log("Packet Dispatch error:", e);
                                    return;
                                }
                        } catch (e) {
                            console.log("Packet Encryption error:", e);
                            return;
                        }
                    }catch (e){
                        console.log("Packet Enc Key Generation error:", e);
                        return;
                    }
                } catch (e) {
                    console.log("Packet processing error:", e);
                    return;
                }
        } catch (e) {
            console.log("Invalid JSON:", msg.toString());
            return;
        }
    }else{
        prevmessages.get(ws.id).push(msg);
        msg = decryptRSA(msg);
        console.log(msg); // REMOVE AT DEPLOY, this prints the Session_Key, THE MOST SECRET NUMBER
        session.set(ws.id, msg);
        console.log("New Secure Connection Established:", ws.id.toString().substring(0, 4), "...", " -- USED RSA SECURE --");
        return;
    }
}


function send(ws, pack, msg) {
   if (ws.readyState === WebSocket.OPEN) {
        console.log("Sent message to client {", ws.id.toString().substring(0, 4), "...}  :  \"", msg, "\"");
        var out = JSON.stringify({p: pack, m: msg});
        ws.send(out);
        session_key.set(ws.id, session_key.get(ws.id) + 1);
        msgcount.set(ws.id, msgcount.get(ws.id) + 1);
        total_messages_sent++;
    }else{
        console.log("Failed to send message to client {", ws.id.toString().substring(0, 4), "...}  :  \"", msg, "\"");
        total_messages_failed++;
    }
}


function encrypt(msg, key) {
    msg = msg.toLowerCase();

    let buffer = "";

    // Convert each character to a 2-digit index
    for (const ch of msg) {
        const index = alphanum.indexOf(ch);
        if (index === -1) throw new Error(`Unsupported character: ${ch}`);

        buffer += index.toString().padStart(2, "0");
    }

    let encrypted = "";

    // Add repeating key digits
    for (let i = 0; i < buffer.length; i++) {
        const digit = Number(buffer[i]);
        const keyDigit = Number(key[i % key.length]);

        encrypted += (digit + keyDigit) % 10;
    }

    return encrypted;
}

function decrypt(cipher, key) {
    let buffer = "";

    for (let i = 0; i < cipher.length; i++) {
        const digit = Number(cipher[i]);
        const keyDigit = Number(key[i % key.length]);

        buffer += (digit - keyDigit + 10) % 10;
    }

    let msg = "";

    for (let i = 0; i < buffer.length; i += 2) {
        const index = Number(buffer.substring(i, i + 2));
        msg += alphanum[index];
    }

    return msg;
}

function parse(ws, data){
    var payload = "";

    // must be lowercase, and must be a string
    // all ports:
    if(data.port == "tennis"){ // P1
        payload = JSON.stringify({port: "tennis", payload: "pong"});

    }else if (data.port == "echo"){ // P2
        payload = (JSON.stringify({port: "echo", payload: data.payload}));

    }else if (data.port == "log"){ // P3
        console.log("Client {", ws.id.toString().substring(0, 4), "...}  :  Logs:  \"" , data.payload, "\"");
        payload = (JSON.stringify({port: "null", payload: ""}));

    }else if (data.port == "time"){ // P4
        if (data.payload == "now"){
            payload = (JSON.stringify({port: "time", payload: Date.now()}));
        }else if (data.payload == "iso"){
            payload = (JSON.stringify({port: "time", payload: new Date().toISOString()}));
        }else{
            payload = (JSON.stringify({port: "time", payload: new Date().getTime()}));
        }
    }else if (data.port == "file"){ // P5
        if (data.payload.action == "upload"){
            payload = (JSON.stringify({port: "file", payload: "upload"}));
        }else if (data.payload.action == "download"){
            let def = "333"
            payload = (JSON.stringify({port: "file", payload: def}));
        }else{
            payload = (JSON.stringify({port: "file", payload: "unknown action"}));
        }
    }else if (data.port == "auth"){ // P6
        if (data.payload.action == "request"){
            let def = JSON.stringify({publicKey: publicKey.export({ type: 'pkcs1', format: 'pem' })});
            payload = (JSON.stringify({port: "auth", payload: def}));
        }else if (data.payload.action == "provide"){
            downstream_key.set(ws.id, data.payload.key);
            payload = (JSON.stringify({port: "auth", payload: "secured"}));
        }else{
            payload = (JSON.stringify({port: "auth", payload: "unknown action"}));
        }
    }else if (data.port == "service"){ // P7
        payload = service(ws, data.payload)
    }else{
        payload = JSON.stringify({type: "ERROR", message: "Unknown port"});
        console.log("Unknown port: ", data.port);
    }
    return payload;
}


/*
V8
PUBLIC KEY
n = 485862720224909
e = 65537

PRIVATE KEY
n = 485862720224909
d = 437837615077301
*/
function decryptRSA(encrypted) {
    var U = 1;
    var base = encrypted;
    // e is the private exponent for decryption
    var exp = 437837615077301;
    while (exp > 0) {
        if (exp % 2 == 1) {
            U = modMultiplication(U, base, 485862720224909);
        }
        base = modMultiplication(base, base, 485862720224909);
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


//  generating a unique and secure key from an RSA Encrypted Session_Key
/*
function getKey(ws, nonce){
    var temp = session.get(ws.id);
    var inte = (Math.floor(temp / 10000) % 100) + 1;
    var sm2 = temp%100;

    for (var i = 0; i < (nonce*sm2); i++) {
        temp = (MM(Temp, 1664525, 4294967296) + 1013904223 ) % 4294967296; // random numbers
    }

    for (var i = 0; i < (4*inte); i++) {
        temp = (MM(Temp, 1890423, 5139824513) + 7661530211 ) % 5139824513; // random numbers
    }

    var len = (Math.floor(temp/100)%8)+3;
    var mod = 1;
    for (var i = 0; i < (len); i++) {
        mod = mod * 10;
    }

    return temp%mod;
}
*/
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
    //console.log("FP: ", temp) - unused debug
    // so we run a ratchet latch, no matter what this runs at the end, and is repeated so many times that its not reversible, 
    // therefore knowing the key to nonce #7 doesnt give the key to nonce #8 without the session_key
    for (var i = 0; i < (4*inte); i++) {
        temp = (modMultiplication(temp, 1890423, 5139824513) + 7661530211 ) % 5139824513; // random numbers
    }
    //console.log("FR: ", temp) - unused debug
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

function service(ws, data){
    var args = JSON.parse(data.toString());
    if (args.access == "RAI"){ 
        // "R" uby OS "AI"
    }else if (args.access == "website") {
        // args.url
    }else if (args.access == "wifi"){
        // wifi
    }else{
        return JSON.stringify({port: "service", payload: "unknown service"});
    }
    return null;
}

console.log("Running on ws://localhost:8080...");