const WebSocket = require("ws");

const wss = new WebSocket.Server({ port: 8080 });

const clients = [];

wss.on("connection", (ws) => {
    clients.push(ws);

    ws.on("message", (msg) => {
        // Broadcast to everyone
        for (const client of clients) {
            if (client.readyState === WebSocket.OPEN) {
                client.send(msg.toString());
            }
        }
    });

    ws.on("close", () => {
        const i = clients.indexOf(ws);
        if (i !== -1) clients.splice(i, 1);
    });
});

console.log("Running on ws://localhost:8080");