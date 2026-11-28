# Use: source ./env.sh
_JHONES_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PATH="$_JHONES_DIR/bin:$_JHONES_DIR/.venv/bin:$PATH"
export WIRESHARK_MCP_TSHARK_PATH="$_JHONES_DIR/bin/tshark"
export WIRESHARK_MCP_CAPINFOS_PATH="$_JHONES_DIR/bin/capinfos"
export WIRESHARK_MCP_MERGECAP_PATH="$_JHONES_DIR/bin/mergecap"
export WIRESHARK_MCP_EDITCAP_PATH="$_JHONES_DIR/bin/editcap"
export WIRESHARK_MCP_DUMPCAP_PATH="$_JHONES_DIR/bin/dumpcap"
export WIRESHARK_MCP_TEXT2PCAP_PATH="$_JHONES_DIR/bin/text2pcap"
unset _JHONES_DIR
