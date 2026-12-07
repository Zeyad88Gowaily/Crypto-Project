from __future__ import annotations
from abc import ABC, abstractmethod
from .framing import MessageType
from .config import MAX_FAILED_LOGINS # Max is 5


class ProtocolError(Exception):
    pass

# STATE PATTERN 
class State(ABC):
    is_encrypted: bool = False
    
    @abstractmethod
    def handle_message(self, fsm: ConnectionFSM, message_type: MessageType, sequence_number: int, payload: bytes) -> 'State':
        pass
    
    
class ConnectionFSM:
    def __init__(self, role: str):
       if role not in ("client", "server"):
           raise ValueError("Invalid role. Must be either 'client' or 'server'.")
       
       self.role: str = role
       self.state: State = InitState()  
       self.tx_seq: int = 0
       self.rx_seq: int = 0
       self.failed_auth_attempts: int = 0
       
    def is_encrypted(self) -> bool:
        return self.state.is_encrypted
    
    def is_authenticated(self) -> bool:
        return isinstance(self.state, AuthenticatedState)  
    
    def is_closed(self) -> bool:
        return isinstance(self.state, ClosedState)
    
    def next_tx_seq(self) -> int:
        seq = self.tx_seq
        self.tx_seq += 1
        return seq
    
    def transition_to (self, new_state: State) -> None:
        if self.is_closed():
            raise ProtocolError("Cannot transition from a closed state.")
        self.state = new_state
        
    def on_receive(self, message_type: MessageType, sequence_number: int, payload: bytes) -> 'State':
        if self.is_closed():
            raise ProtocolError("Connection is already closed.")
        
        # Replay or out of order frame       
        if sequence_number != self.rx_seq:
            self.close(reason=f"Sequence number mismatch. Expected {self.rx_seq}, got {sequence_number}.")
            raise ProtocolError(f"Sequence number mismatch. Expected {self.rx_seq}, got {sequence_number}.")
        self.rx_seq += 1
        
        # Close OR Error Msgs
        if message_type in (MessageType.MSG_CLOSE, MessageType.MSG_ERROR):
            self.close(reason=f"Received {message_type.name}.")
            return self.state
        
        # Delegate to the current state for handling the message
        try: 
            new_state = self.state.handle_message(self, message_type, sequence_number, payload)
            if new_state is not None:
                self.state = new_state
            return self.state
        except ProtocolError as e:
            self.close(reason=str(e))
            raise
          
        
    def close(self, reason: str) -> None:
        self.state = ClosedState(reason=reason)
        
    
 
class InitState(State):
    is_encrypted: bool = False
    
    def handle_message(self, fsm: ConnectionFSM, message_type: MessageType, sequence_number: int, payload: bytes) -> 'State':
        if fsm.role == "server" and message_type == MessageType.Client_Hello:
            return HelloState()
        raise ProtocolError(f"Unexpected message type {message_type} in INIT state for role {fsm.role}.")
       

class HelloState(State):
    is_encrypted: bool = False
    
    def handle_message(self,fsm: ConnectionFSM, message_type: MessageType, sequence_number: int, payload: bytes) -> 'State':
        if fsm.role == "client" and message_type == MessageType.Server_Hello:
            return KeyExchangeState()
        elif fsm.role == "server" and message_type == MessageType.Key_Exchange:
            return AwaitAuthState()
        raise ProtocolError(f"Unexpected message type {message_type} in HELLO state for role {fsm.role}.")
  
  
class KeyExchangeState(State):
    is_encrypted: bool = False # It is false because the key exchange is not yet complete, so messages are not encrypted yet.
    
    def handle_message(self, fsm: ConnectionFSM, message_type: MessageType, sequence_number: int, payload: bytes) -> 'State':
        raise ProtocolError(f"Unexpected message type {message_type} in KEY_EXCHANGE state for role {fsm.role}.")     

class AwaitAuthState(State):
    is_encrypted: bool = True
    
    def handle_message(self, fsm: ConnectionFSM, message_type: MessageType, sequence_number: int, payload: bytes) -> 'State':
        if fsm.role == "server" and message_type == MessageType.AUTH_REQUEST:
            return AuthenticatingState()
        raise ProtocolError(f"Unexpected message type {message_type} in AWAIT_AUTH state for role {fsm.role}.")

class AuthenticatingState(State):
    is_encrypted: bool = True
    
    def handle_message(self, fsm: ConnectionFSM, message_type: MessageType, sequence_number: int, payload: bytes) -> State:
        if fsm.role == "client" and message_type == MessageType.AUTH_OK:
            fsm.failed_auth_attempts = 0
            return AuthenticatedState()
        
        if fsm.role == "client" and message_type == MessageType.AUTH_DENIED:
            fsm.failed_auth_attempts += 1
            
            if fsm.failed_auth_attempts < MAX_FAILED_LOGINS:
                return AwaitAuthState()  # Retry allowed (< 5 attempts)
            return ClosedState("AUTH_DENIED (max attempts reached)")
        
        raise ProtocolError(f"Unexpected {message_type.name} in AuthenticatingState ({fsm.role})")

class AuthenticatedState(State):
    is_encrypted: bool = True
    _ALLOWED_MSGS = {
        MessageType.MSG_CHAT,
        MessageType.MSG_ACK,
        MessageType.MSG_CHUNK,
        MessageType.MSG_CLOSE,
        MessageType.MSG_END,
        MessageType.MSG_ERROR,
        MessageType.MSG_METADATA,
    }
    
    def handle_message(self, fsm: ConnectionFSM, message_type: MessageType, sequence_number: int, payload: bytes) -> 'State':
        if message_type not in self._ALLOWED_MSGS:
            raise ProtocolError(f"Unexpected message type {message_type} in AUTHENTICATED state.")
        return self  # Stay in the same state

class ClosedState(State):
    is_encrypted: bool = False
        
    def __init__(self, reason: str):
        self.reason = reason

    def handle_message(self, fsm: ConnectionFSM, message_type: MessageType, sequence_number: int, payload: bytes) -> 'State':
        raise ProtocolError(f"Connection is closed. Reason: {self.reason}")
            