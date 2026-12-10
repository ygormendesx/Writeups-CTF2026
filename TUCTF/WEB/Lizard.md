# Lizard

**TUCTF 2026**

**Category:** Web  
**Challenge:** Lizard

### Overview

Lizard was a browser-based rhythm game called *Lizard Dance Revolution*. Lizards descended four lanes, and I had to press the matching key when each one reached the hit zone. The objective was to reach **1,000,000 points**. The challenge description added a warning: *"Play the lizard game and get the flag! It's that easy! (Or is it?)"*

At first I investigated whether the WebSocket protocol exposed an easier way to manipulate the score or trigger a win. The tests showed no useful shortcut: the server provided the score and adjudicated key presses. However, it also broadcast each active lizard's lane, position, speed and identifier. That was enough information to automate the game without forging its state.

The key was timing. My initial bot pressed near position `0.97` and missed frequently because the lizard kept moving while the WebSocket message traveled to the server. Triggering at `0.80` worked much better on my connection. The final run built a combo multiplier of x25 and received a server-generated `win` message at **1,002,300 points**.

```text
Inspect /static/game.js and the WebSocket messages
    → find server broadcasts of lizard positions
    → test, but fail to bypass, the server's scoring logic
    → automate one press per lizard id
    → calibrate the trigger point against network latency
    → reach 1,002,300 points and receive the win message
    → recover the flag
```

### Mapping the client-side protocol

The page loaded `/static/game.js`, which established a WebSocket connection to the same host:

```javascript
const protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
this.ws = new WebSocket(protocol + '//' + location.host + '/ws');
```

The client used three outgoing message types: `startGame`, `stopGame`, and `keyPress`. A key press sent its lane and a client-side timestamp:

```javascript
startGame() { this.sendMessage({type: 'startGame'}) /* ... */ }
stopGame()  { this.sendMessage({type: 'stopGame'}) /* ... */ }

handleKeyPress(lane) {
    this.sendMessage({
        type: 'keyPress',
        lane: lane,
        time: Date.now()
    });
}
```

I also found the handler for the server's `win` response:

```javascript
case 'win':
    this.gameState = response.state;
    this.showWinMessage(response.message, response.flag);
```

The browser code did not contain a flag. It expected the server to send one after the win condition was met.

### Observing the WebSocket state

I opened a separate WebSocket in the browser console, submitted `startGame`, and inspected the responses. The service initially returned `gameState`, then `gameStarted`, followed by frequent `gameUpdate` broadcasts. A representative update contained:

```json
{
  "type": "gameUpdate",
  "state": {
    "score": 0,
    "multiplier": 1,
    "combo": 0,
    "isPlaying": true,
    "bpm": 120,
    "lizards": [
      {
        "id": "client_1796421741793452438_3616_lizard_1796421741951167579",
        "lane": 0,
        "position": 0.025974798546040546,
        "speed": 0.025974798546040546,
        "active": true,
        "createdAt": 1796421741951
      }
    ]
  }
}
```

The positions advanced over successive updates toward the hit zone near `1.0`. A submitted key press resulted in a `hit` or `miss` response, for example:

```json
{"type":"hit","success":true,"score":200,"message":"+200 points! Combo: 1 (x1)"}
{"type":"miss","message":"Miss! Combo broken."}
```

These abbreviated examples omit the accompanying `state` field. The important observation was that I could see the lizards' exact current positions and their lanes before choosing what to press.

### Testing possible shortcuts

Before writing the bot, I checked whether the service would accept client-controlled state or alternative messages. I used fresh connections for the probes.

| Probe | Observed result |
| --- | --- |
| `keyPress` with `time` shifted by ±500 ms, −100,000 ms, or `1e12` | No scoring change attributable to the client timestamp |
| `startGame` with extra `score`, `multiplier`, `bpm`, or nested `state` fields | The game still started with `score: 0`, `multiplier: 1`, `bpm: 120` |
| Message types `foo`, `getState`, `win`, and `setScore` | An empty, zero-valued response rather than the requested state change |
| Invalid lanes `-1` and `99` | Counted as misses |
| Lane values `"0"`, `[0,1,2,3]`, and `0.5` | No response observed |
| 50 identical presses aimed at one lizard, repeated in three tests | One hit across 150 presses; the remaining presses were misses |

The burst tests gave me no evidence of a useful double-hit or scoring race under those conditions. They do not establish that every possible race condition is impossible.

I also checked HTTP routes including `/flag`, `/api`, `/admin`, `/.git/HEAD`, and `/robots.txt`. They returned the game's index page; `/health` returned `OK`. The visible static files were `game.js`, `lizard.mp3`, and `style.css`. I examined the 8,109-byte audio file as well, but found only encoder-related strings, not flag material.

At that point I stopped looking for a shortcut and focused on reaching the stated score through normal `keyPress` messages.

### Understanding the scoring

The server's hit responses showed base scores of **100, 150, 200, and 300 points**, depending on the timing of a press relative to the hit zone. The combo increased the multiplier. During testing I observed x1 initially, x5 around combo 20, x10 around combos 30–32, and x25 around combos 85–88.

A miss reset the combo and multiplier. To reach one million points efficiently, the bot needed sustained accurate presses, not just a high volume of inputs.

### Calibrating for network latency

My first automation attempt waited until a lizard reached approximately `position = 0.97`. In a 20-second test it produced **14 hits out of 37 judgements**.

The problem was timing relative to the server. I saw the position in a broadcast, then sent a key press back over the network. By the time the server processed it, the lizard had advanced.

I compared earlier trigger points in short tests:

| Trigger position | Judgements | Hits | Typical score |
| --- | ---: | ---: | --- |
| `0.93` | 25 | 24 | Mostly `+100` per hit |
| `0.88` | 12 | 11 | Mostly `+100` per hit |
| `0.80` | 24 | 24 | `+150` to `+300` at x1; later `+750` to `+1500` at x5 |

For my connection, **`0.80` achieved 24/24 hits in the calibration run** and produced better score tiers. This was a measured threshold for that connection, not a universal value.

### Building and running the bot

The bot needed to act on the most recent server state, but only once per lizard. The `sent` set tracked lizard IDs so that repeated `gameUpdate` broadcasts would not cause duplicate presses and break the combo.

I ran the bot from the browser's DevTools console. During the competition, a logging variant captured hit, miss, and other responses; I subsequently ran the compact version below on a fresh connection and confirmed that it reached the `win` message independently.

The final part of the recorded run showed the multiplier at x25:

```text
+2500 points! Combo: 85 (x25)   → 989800
+7500 points! Combo: 86 (x25)   → 997300
+2500 points! Combo: 87 (x25)   → 999800
```

The following hit pushed the total to **1,002,300**. The server replied:

```json
{
  "type": "win",
  "success": true,
  "score": 1002300,
  "message": "🎉 CONGRATULATIONS! You reached 1002300 points! Here's your flag: TUCTF{l1z&rd_phas3_m0dulat1on}",
  "flag": "TUCTF{l1z&rd_phas3_m0dulat1on}",
  "state": {
    "score": 1002300,
    "multiplier": 25,
    "combo": 88,
    "isPlaying": false,
    "bpm": 120
  }
}
```

The response above retains the relevant fields and omits the longer `lizards` array. The flag contains a literal ampersand (`&`). It is part of the flag, not an encoded value that must be converted before submission.

The recorded session identifier and last lizard's creation timestamp also indicate an elapsed time of approximately **159 seconds**, consistent with the successful run taking under three minutes.

### Exploit flow

1. Inspect `/static/game.js` to identify the WebSocket endpoint, outgoing messages, and server-generated `win` response.
2. Observe `gameUpdate` broadcasts to collect each active lizard's lane, position, and identifier.
3. Test client timestamp manipulation, injected state fields, alternate message types, invalid lanes, and bursts of key presses.
4. Implement a bot that tracks lizard IDs and sends only one `keyPress` for each eligible lizard.
5. Calibrate the trigger point; use `position >= 0.80` for the tested connection.
6. Sustain the combo until the score exceeds 1,000,000.
7. Extract the flag from the server's `win` message.

### Complete exploit

This is the compact browser-console bot used to reproduce the win. Open the challenge page and execute it in DevTools. It reads the server's broadcasts, presses the appropriate lane once per lizard, and prints the flag from the `win` message.

```javascript
const w=new WebSocket('wss://'+location.host+'/ws');let st=null;const sent=new Set();
w.onmessage=e=>{const m=JSON.parse(e.data);st=m.state||st;if(m.flag)console.log('FLAG:',m.flag);};
w.onopen=()=>{w.send('{"type":"startGame"}');setInterval(()=>{for(const l of (st?.lizards||[]))if(l.active&&!sent.has(l.id)&&l.position>=0.80&&l.position<1.05){sent.add(l.id);w.send(JSON.stringify({type:'keyPress',lane:l.lane,time:Date.now()}));}},2);};
```

The `0.80` threshold was calibrated on my connection; different network conditions can change the ideal timing. The final script requires no local dependencies or additional exploitation framework.

### Flag

```text
TUCTF{l1z&rd_phas3_m0dulat1on}
```

### Takeaway

Lizard was an interesting change from challenges that end with a forged request or a direct vulnerability trigger. I tested several ways to manipulate the server's scoring logic, but none produced a useful shortcut. The successful approach was to use the information the game intentionally broadcast and automate the interaction it expected.

The most important discovery was not the bot itself, which was only a few lines of JavaScript, but **how network latency changed the correct time to act**. Pressing close to the visible hit zone was too late once the message reached the server. Measuring hit rates at different thresholds and tracking each lizard to avoid duplicate presses turned an unreliable script into a winning one.

The challenge illustrates an automation limitation in real-time games that expose precise state to their clients: even when scorekeeping stays on the server, a client with full timing information can reproduce accurate inputs. That was the path to the flag here, without bypassing the server's score validation.
