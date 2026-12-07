from enum import IntEnum
import socket
import struct

# Frame Header
HEADER_FORMAT = "!IBI" #big-endian: 4 byte len, 1 byte type, 4 byte seq
HEADER_SIZE = struct.calcsize(HEADER_FORMAT) # 9 bytes
MAX_FRAME_SIZE = 1_048_576 # 1 MB - Safety limit

class MessageType(IntEnum):
    """Enumeration for message types."""
    Client_Hello = 0x01
    Server_Hello = 0x02
    Key_Exchange = 0x03
    AUTH_REQUEST = 0x04
    AUTH_OK = 0x05
    AUTH_DENIED = 0x06
    MSG_CHAT = 0x07
    MSG_METADATA = 0x08
    MSG_CHUNK = 0x09
    MSG_END = 0x0A
    MSG_ACK = 0x0B
    MSG_ERROR = 0x0C
    MSG_CLOSE = 0x0D
    
# Construct Frame
def construct_frame(message_type: MessageType, sequence_number: int, payload: bytes) -> bytes:
    return struct.pack(HEADER_FORMAT, len(payload), message_type.value, sequence_number) + payload

# Send & Recieve Frame
def send_frame(sock: socket.socket, message_type: MessageType, sequence_number: int, payload: bytes) -> None:
    frame = construct_frame(message_type, sequence_number, payload)
    sock.sendall(frame)

def receive_frame(sock: socket.socket) -> tuple[MessageType, int, bytes]:
  buffer = bytearray()
  
  while len(buffer) < HEADER_SIZE:
      data = sock.recv(HEADER_SIZE - len(buffer))
      
      if not data:
        raise ConnectionError("Socket closed while receiving frame header.")
      buffer.extend(data)
      
  payload_length, message_type_value, sequence_number = struct.unpack(HEADER_FORMAT, buffer)
  
  if payload_length > MAX_FRAME_SIZE:      
      raise ValueError(f"Payload length {payload_length} exceeds maximum allowed size {MAX_FRAME_SIZE}.")
  
  message_type = MessageType(message_type_value)
  
  payload = bytearray()
  while len(payload) < payload_length:
        data = sock.recv(payload_length - len(payload))
        
        if not data:
            raise ConnectionError("Socket closed while receiving frame payload.")
        payload.extend(data)
  
  return message_type, sequence_number, bytes(payload)
