# Gateway Authentication System

A secure gateway authentication system implementing a custom protocol with sensor nodes, users, and a central gateway server. Features include sensor registration, user registration, binding, and mutual authentication with session management.

## Project Structure

```
.
├── backend/          # Python backend (Flask API + Gateway server)
│   ├── api_server.py
│   ├── gateway_server.py
│   ├── sensor_node.py
│   ├── user_client.py
│   ├── network/
│   └── protocol/
├── frontend/         # React + Vite frontend
│   └── src/
└── README.md
```

## Prerequisites

- Python 3.8+
- Node.js 16+
- npm or yarn

## Setup & Installation

### 1. Clone the Repository

```powershell
git clone https://github.com/yourusername/gateway-auth-system.git
cd gateway-auth-system
```

### 2. Backend Setup

```powershell
# Create and activate virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# Install dependencies
pip install -r backend/requirements.txt
```

### 3. Frontend Setup

```powershell
cd frontend
npm install
cd ..
```

## Running the Application

You'll need **two terminal windows** - one for backend, one for frontend.

### Terminal 1: Backend Server

```powershell
# Activate virtual environment (if not already active)
.\.venv\Scripts\Activate.ps1

# Run the backend API server
python backend/api_server.py
```

This starts:
- Flask API server on `http://127.0.0.1:5000`
- Gateway TCP listener on port `8000`
- Gateway UDP listener on port `9000`

### Terminal 2: Frontend Development Server

```powershell
cd frontend
npm run dev
```

The frontend will be available at `http://localhost:5173`

## Usage

### 1. Register a Sensor
- Enter a sensor ID (e.g., `sensor-1`)
- Click "Register Sensor"
- The sensor receives an initial SID (Session ID)

### 2. Register a User
- Enter username and password
- Click "Register User"
- The user receives a DID (Device ID)

### 3. Bind User to Sensor
- Enter the username and sensor ID
- Click "Bind User ↔ Sensor"
- This associates the user with the sensor

### 4. Authenticate
- Enter username, password, and sensor ID
- Click "Authenticate"
- Watch the Message Flow section to see the M1-M4 authentication protocol in action

## Features

- **Sensor Registration**: Register sensor nodes with unique identifiers
- **User Registration**: Create user accounts with secure password handling
- **Binding**: Associate users with specific sensors
- **Authentication**: Complete M1-M4 mutual authentication flow
- **Real-time Message Flow**: Visualize the authentication protocol messages
- **Session Management**: Track active sessions and SID updates
- **Log Management**: View and clear protocol message logs

## API Endpoints

- `POST /sensor/register` - Register a new sensor
- `POST /user/register` - Register a new user
- `POST /bind` - Bind user to sensor
- `POST /authenticate` - Authenticate user with sensor
- `GET /logs` - Retrieve message logs
- `POST /logs/clear` - Clear all logs
- `GET /users` - List all registered users
- `GET /sensors` - List all registered sensors
- `GET /sensor/status` - Get sensor status

## Technologies Used

### Backend
- Python 3
- Flask (REST API)
- Custom TCP/UDP protocol implementation
- Threading for concurrent server operations

### Frontend
- React 18
- Vite
- CSS3

## License

MIT

## Contributing

Pull requests are welcome. For major changes, please open an issue first to discuss what you would like to change.
