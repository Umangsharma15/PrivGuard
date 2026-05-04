# app.py
# This is the main server — the brain that connects everything.
# 
# It does three things:
# 1. Runs a background simulation loop (Red Team attacks, Blue Team defends)
# 2. Sends live events to the dashboard via WebSocket in real time
# 3. Exposes REST API endpoints for manual control

import time
import random
import threading

from flask import Flask, jsonify, request, send_from_directory
from flask_socketio import SocketIO, emit
from flask_cors import CORS

from red_team import RedTeamAgent
from blue_team import BlueTeamDefender

# ── App Setup ────────────────────────────────────────────────────────────────

app = Flask(__name__)
app.config['SECRET_KEY'] = 'adversarial-defence-secret'

# Allow all origins — needed so your HTML file can talk to this server
CORS(app, resources={r"/*": {"origins": "*"}})

# SocketIO enables WebSocket — real-time push events to the dashboard
# async_mode='eventlet' makes it work efficiently
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='eventlet')

# ── Create the Red and Blue Team instances ───────────────────────────────────

print("Initialising Red Team...")
red = RedTeamAgent()

print("Initialising Blue Team (this trains the ML model)...")
blue = BlueTeamDefender()

# Global flag to control the simulation loop
simulation_running = False

# ── REST API Routes ───────────────────────────────────────────────────────────

@app.route('/')
def index():
    """Serve the dashboard UI."""
    return send_from_directory('.', 'dashboard.html')


@app.route('/api/status', methods=['GET'])
def get_status():
    """
    Returns the current state of the whole system.
    The dashboard calls this on load to show initial numbers.
    """
    blue_stats = blue.get_stats()
    red_stats = red.get_stats()
    return jsonify({
        **blue_stats,
        "red_stats": red_stats,
        "simulation_running": simulation_running
    })


@app.route('/api/simulate/start', methods=['POST'])
def start_simulation():
    """
    Start the automatic attack simulation loop.
    Red Team fires attacks every ~0.8 seconds in a background thread.
    """
    global simulation_running
    
    if not simulation_running:
        simulation_running = True
        # Run simulation in a daemon thread so it doesn't block the server
        thread = threading.Thread(target=run_simulation_loop, daemon=True)
        thread.start()
        print("Simulation started.")
    
    return jsonify({"status": "started", "message": "Simulation is running"})


@app.route('/api/simulate/stop', methods=['POST'])
def stop_simulation():
    """Stop the simulation loop."""
    global simulation_running
    simulation_running = False
    print("Simulation stopped.")
    return jsonify({"status": "stopped"})


@app.route('/api/attack/manual', methods=['POST'])
def manual_attack():
    """
    Fire a single manual attack.
    The dashboard can call this so judges can type their own payloads.
    
    POST body: { "payload": "' OR 1=1--" }
    """
    data = request.get_json() or {}
    
    # If no payload provided, generate one automatically
    if 'payload' in data:
        attack = {
            "payload": data['payload'],
            "category": red._detect_category(data['payload']),
            "strategy": "manual"
        }
    else:
        attack = red.generate_attack()
    
    # Run it through the Blue Team
    result = process_attack(attack)
    return jsonify(result)


# ── Simulation Loop ───────────────────────────────────────────────────────────

def run_simulation_loop():
    """
    The main GAN loop — runs in a background thread.
    
    Every 0.8 seconds:
    1. Red Team generates an attack payload
    2. Blue Team classifies it
    3. Result is emitted to the dashboard via WebSocket
    4. If bypass: Blue Team retrains, Red Team records reward
    """
    global simulation_running
    
    print("Simulation loop running...")
    
    while simulation_running:
        # Generate next attack
        attack = red.generate_attack()
        
        # Defend against it and handle retraining if bypassed
        result = process_attack(attack)
        
        # Small random delay (0.5 to 1.2 seconds) — looks more realistic on demo
        time.sleep(random.uniform(0.5, 1.2))
    
    print("Simulation loop stopped.")


def process_attack(attack):
    """
    Central function — handles one complete attack cycle.
    
    1. Blue Team defends
    2. If BYPASS: retrain + notify Red Team + emit retrain event
    3. Emit attack event to dashboard via WebSocket
    4. Return result
    """
    payload = attack['payload']
    
    # Blue Team classifies the payload
    result = blue.defend(payload)
    result['category'] = attack.get('category', 'unknown')
    result['strategy'] = attack.get('strategy', 'unknown')
    
    if result['verdict'] == 'BYPASS':
        # Red Team records this as a success (reward++)
        red.record_bypass(payload)
        
        # Blue Team retrains on this bypass — the GAN learning signal
        retrain_result = blue.retrain(payload)
        
        # Add retrain info to the result
        result['retrained'] = True
        result['new_accuracy'] = retrain_result['new_accuracy']
        result['new_version'] = retrain_result['model_version']
        
        # Push a separate retrain event to the dashboard
        # This is what updates the accuracy chart and retrain log
        socketio.emit('retrain_event', {
            "payload": payload[:60],
            "category": result['category'],
            "new_accuracy": retrain_result['new_accuracy'],
            "model_version": retrain_result['model_version']
        })
        
    else:
        # Red Team records this as a failure (reward--)
        red.record_blocked(payload)
        result['retrained'] = False
    
    # Push the attack event to ALL connected dashboard clients
    # This is what makes the live feed update in real time
    socketio.emit('attack_event', result)
    
    return result


# ── WebSocket Events ──────────────────────────────────────────────────────────

@socketio.on('connect')
def handle_connect():
    """Called when a dashboard client connects via WebSocket."""
    print("Dashboard client connected.")
    # Send current stats immediately so the dashboard shows real numbers on load
    emit('initial_stats', blue.get_stats())


@socketio.on('disconnect')
def handle_disconnect():
    print("Dashboard client disconnected.")


# ── Run the Server ────────────────────────────────────────────────────────────

if __name__ == '__main__':
    print("\n" + "="*50)
    print("  Adversarial Defence System — Backend")
    print("  Running at: http://localhost:5000")
    print("="*50 + "\n")
    
    # Run with eventlet for proper WebSocket support
    socketio.run(app, debug=False, port=5000, host='0.0.0.0')