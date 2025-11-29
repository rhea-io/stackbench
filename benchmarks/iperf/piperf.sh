#!/bin/bash

set -euo pipefail

# Default values
START_PORT=5201
CPORT="" # Default client port (iperf default)
NUM_INSTANCES=4
SERVER_IP="localhost"
BIND_IP="0.0.0.0"
DURATION=30
MODE="client"  # can be "server" or "client"
WINDOW_SIZE=""
BUFFER_SIZE=""
LENGTH=""
BIDIRECTIONAL=false  # New option for bidirectional testing
EXTRA_ARGS=""
FQ_RATE=""
WORKING_DIR="$(pwd)"
CPU_CORES=""  # Comma-separated list of CPU cores
IPERF_BIN="iperf3"  # Default iperf3 binary path
CONTROL_FD=""  # Control file descriptor for first instance
RCV_LOWAT=""  # Socket receive low watermark
LINGER=false  # Socket linger option
NAME="iperf"
TRUNC=false
CHECKSUM=false # New option for checksumming

# Help function
show_help() {
    echo "Usage: $0 [--server <BIND_IP>|--client SERVER_IP] [OPTIONS]"
    echo "Options:"
    echo "  --help                Show this help message"
    echo "  --server BIND_IP      Run in server mode"
    echo "  --client SERVER_IP    Run in client mode (specify server IP)"
    echo "  --port PORT           Starting port number (default: 5201)"
    echo "  --cport CPORT         Starting client port number (optional)"
    echo "  --instances NUM       Number of parallel instances (default: 4)"
    echo "  --time SECONDS        Test duration in seconds (default: 30)"
    echo "  --window SIZE         Set window size (optional, format: n[KMG])"
    echo "  --buffer SIZE         Set buffer length (optional, format: n[KMG])"
    echo "  --fqrate RATE         Set FQ rate (optional, format: n[KMG])"
    echo "  --length BYTES        Set test length in bytes (optional, format: n[KMG])"
    echo "  --directory PATH      Set working directory (default: current directory)"
    echo "  --affinity CORES      Comma-separated list of CPU cores to use (e.g., '0,2,4,6')"
    echo "  --iperf PATH          Path to iperf3 binary (default: $IPERF_BIN)"
    echo "  --bidir              Enable bidirectional testing"
    echo "  --rcv-lowat SIZE     Set socket receive low watermark size"
    echo "  --linger             Enable socket linger"
    echo "  --trunc              Truncate received data"
    echo "  --checksum           Enable checksumming"
    echo "  --name NAME          Name of the test"
    echo "  --extra-args EXTRA    Extra arguments"
}

# Use enhanced getopt
if ! ARGS=$(getopt -o h \
    --long help,server:,client:,port:,cport:,instances:,time:,window:,buffer:,fqrate:,length:,directory:,affinity:,iperf:,bidir,rcv-lowat:,linger,extra-args:,trunc,name:,checksum \
    -n "$0" -- "$@"); then
    echo "Error parsing arguments" >&2
    exit 1
fi

eval set -- "$ARGS"

# Parse command line arguments
while true; do
    case "$1" in
        --help|-h)
            show_help
            shift
            ;;
        --server)
            MODE="server"
            BIND_IP="$2"
            shift 2
            ;;
        --client)
            MODE="client"
            SERVER_IP="$2"
            shift 2
            ;;
        --port)
            START_PORT="$2"
            shift 2
            ;;
        --cport)
            CPORT="$2"
            shift 2
            ;;
        --instances)
            NUM_INSTANCES="$2"
            shift 2
            ;;
        --time)
            DURATION="$2"
            shift 2
            ;;
        --window)
            WINDOW_SIZE="$2"
            shift 2
            ;;
        --buffer)
            BUFFER_SIZE="$2"
            shift 2
            ;;
        --fqrate)
            FQ_RATE="$2"
            shift 2
            ;;
        --length)
            LENGTH="$2"
            shift 2
            ;;
        --directory)
            WORKING_DIR="$2"
            shift 2
            ;;
        --affinity)
            CPU_CORES="$2"
            shift 2
            ;;
        --iperf)
            IPERF_BIN="$2"
            shift 2
            ;;
        --bidir)
            BIDIRECTIONAL=true
            shift
            ;;
        --rcv-lowat)
            RCV_LOWAT="$2"
            shift 2
            ;;
        --linger)
            LINGER=true
            shift
            ;;
        --trunc)
            TRUNC=true
            shift
            ;;
        --name)
            NAME="$2"
            shift 2
            ;;
        --checksum)
            CHECKSUM=true
            shift
            ;;
        --extra-args)
            EXTRA_ARGS="$2"
            shift 2
            ;;
        --)
            shift
            break
            ;;
        *)
            echo "Invalid option: $1" >&2
            show_help
            ;;
    esac
done

# Convert comma-separated CPU cores to array
if [ -n "$CPU_CORES" ]; then
    IFS=',' read -ra CORE_ARRAY <<< "$CPU_CORES"
    if [ "${#CORE_ARRAY[@]}" -lt "$NUM_INSTANCES" ]; then
        echo "Warning: Fewer CPU cores specified than instances. Some instances will share cores."
    fi
fi

# Verify and create working directory if it doesn't exist
if [ ! -d "$WORKING_DIR" ]; then
    mkdir -p "$WORKING_DIR" || { echo "Error: Cannot create working directory $WORKING_DIR"; exit 1; }
fi
cd "$WORKING_DIR" || { echo "Error: Cannot change to working directory $WORKING_DIR"; exit 1; }

# Function to run iperf3 server instances
run_servers() {
    for ((i=0; i<NUM_INSTANCES; i++)); do
        port=$((START_PORT + i))
        result_file="$WORKING_DIR/${NAME}-$i.json"
        echo "Starting iperf3 server on port $port"
        cmd="$IPERF_BIN -s -1 -p $port -J --logfile $result_file"

        # Apply CPU affinity if cores are specified
        if [ -n "$CPU_CORES" ]; then
            core_index=$((i % ${#CORE_ARRAY[@]}))
            core=${CORE_ARRAY[$core_index]}
            echo "Pinning iperf3 server instance $i to CPU core $core"
            cmd="$cmd -A $core"
        fi

        if [ -n "$BIND_IP" ]; then
            cmd="$cmd --bind $BIND_IP"
        fi

        [[ -n "$RCV_LOWAT" ]] && cmd="$cmd --rcv-lowat $RCV_LOWAT"
        [[ "$LINGER" = true ]] && cmd="$cmd --linger"
        [[ "$TRUNC" = true ]] && cmd="$cmd --trunc"
        [[ "$CHECKSUM" = true ]] && cmd="$cmd --checksum"

        cmd="$cmd -- $EXTRA_ARGS"

        echo "$cmd"

        env EVALSYNC_CLIENT_ID="${EVALSYNC_CLIENT_ID:-client}-${i}" $cmd &
    done

    # Wait for Ctrl+C
    echo "All servers started. Press Ctrl+C to stop..."
    wait
}

# Function to run iperf3 client instances
run_clients() {
    # Start all client instances
    for ((i=0; i<NUM_INSTANCES; i++)); do
        port=$((START_PORT + i))
        result_file="$WORKING_DIR/${NAME}-$i.json"
        echo "Starting iperf3 client connecting to $SERVER_IP:$port"
        cmd="$IPERF_BIN -c $SERVER_IP -p $port -t $DURATION -J --logfile $result_file"
        [[ -n "$WINDOW_SIZE" ]] && cmd="$cmd -w $WINDOW_SIZE"
        [[ -n "$BUFFER_SIZE" ]] && cmd="$cmd -l $BUFFER_SIZE"
        [[ -n "$LENGTH" ]] && cmd="$cmd -n $LENGTH"
        [[ -n "$FQ_RATE" ]] && cmd="$cmd --fq-rate $FQ_RATE"
        [[ -n "$RCV_LOWAT" ]] && cmd="$cmd --rcv-lowat $RCV_LOWAT"
        [[ "$LINGER" = true ]] && cmd="$cmd --linger"
        [[ "$BIDIRECTIONAL" = true ]] && cmd="$cmd --bidir"

        # Add client port if specified
        if [ -n "$CPORT" ]; then
            cport=$((CPORT + i))
            cmd="$cmd --cport $cport"
        fi

        # Apply CPU affinity if cores are specified
        if [ -n "$CPU_CORES" ]; then
            core_index=$((i % ${#CORE_ARRAY[@]}))
            core=${CORE_ARRAY[$core_index]}
            echo "Pinning iperf3 client instance $i to CPU core $core"
            cmd="$cmd -A $core"
        fi

        cmd="$cmd -- $EXTRA_ARGS"

        echo "$cmd"

        env EVALSYNC_CLIENT_ID="${EVALSYNC_CLIENT_ID:-client}-${i}" $cmd &
    done

    # Wait for all client processes to finish
    wait

    echo "Tests completed. Results saved in $WORKING_DIR/"
}

# Main execution
echo "Running iperf3 with:"
echo "Mode: $MODE"
echo "Starting Port: $START_PORT"
echo "Number of Instances: $NUM_INSTANCES"
echo "Duration: $DURATION seconds"
echo "Working Directory: $WORKING_DIR"
echo "iperf3 Binary: $IPERF_BIN"
echo "Bidirectional: $BIDIRECTIONAL"
[[ $MODE == "client" ]] && echo "Server IP: $SERVER_IP"
[[ -n "$CPORT" ]] && echo "Starting Client Port: $CPORT"
[[ -n "$WINDOW_SIZE" ]] && echo "Window Size: $WINDOW_SIZE"
[[ -n "$BUFFER_SIZE" ]] && echo "Buffer Size: $BUFFER_SIZE"
[[ -n "$LENGTH" ]] && echo "Test Length: $LENGTH"
[[ -n "$CPU_CORES" ]] && echo "CPU Cores: $CPU_CORES"
[[ -n "$RCV_LOWAT" ]] && echo "RCV Low Watermark: $RCV_LOWAT"
[[ "$LINGER" = true ]] && echo "Linger: enabled"
[[ -n "$CONTROL_FD" ]] && echo "Control FD: $CONTROL_FD (first instance only)"
[[ "$CHECKSUM" = true ]] && echo "Checksum: enabled"

if [[ $MODE == "server" ]]; then
    run_servers
else
    run_clients
fi
