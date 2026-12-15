import base64
import json
import random
import string
import struct
import time
from struct import pack
from typing import Any, ClassVar


def build_request(head_type, body: dict) -> dict:
    return {
        "Head": {
            "Type": head_type
        },
        "Body": body
    }


class Packer:
    buffer: bytes = b''
    length: int = 0

    def get_buffer( self ) -> bytes:
        return pack( "<L", self.length ) + self.buffer

    def add_int( self, data ) -> None:
        self.buffer += pack( "<i", data )
        self.length += 4

    def add_data( self, data: str | bytes ) -> None:
        if isinstance( data, str ):
            data = data.encode( "utf-8" )

        self.buffer += pack( "<L", len( data ) + 1 ) + data + b"\x00"
        self.length += len( data ) + 5


class Parser:
    buffer: bytes = b''
    length: int = 0

    def __init__( self, buffer, length ):
        self.buffer = buffer
        self.length = length

    def parse_int( self ) -> int:
        if len( self.buffer ) < 4:
            raise ValueError( "not enough bytes for int" )

        val = struct.unpack_from( ">I", self.buffer )[ 0 ]
        self.buffer = self.buffer[ 4: ]

        return val

    def parse_bytes( self ) -> bytes:
        if len( self.buffer ) < 4:
            raise ValueError( "not enough bytes for length prefix" )

        length = self.parse_int()

        if length > len( self.buffer ):
            raise ValueError( "length exceeds remaining buffer" )

        buf         = self.buffer[ :length ]
        self.buffer = self.buffer[ length: ]

        return buf

    def parse_str( self ) -> str:
        return self.parse_bytes().decode( 'utf-8' )

class CommandParam:
    Name: str
    IsFilePath: bool
    IsOptional: bool

    def __init__( self, name: str, is_file_path: bool, is_optional: bool ):
        self.Name = name
        self.IsFilePath = is_file_path
        self.IsOptional = is_optional


class Command:
    Name: ClassVar[str]
    Description: ClassVar[str]
    Help: ClassVar[str]
    NeedAdmin: ClassVar[bool]
    Mitr: ClassVar[list[ str ]]
    Params: ClassVar[list[ CommandParam ]]
    CommandId: ClassVar[int]

    def job_generate( self, arguments: dict ) -> bytes:
        return b""


class AgentType:
    Name: ClassVar[str]
    Author: ClassVar[str]
    Version: ClassVar[str]
    MagicValue: ClassVar[int]
    Description: ClassVar[str]
    Arch: ClassVar[list[ str ]]
    Formats: ClassVar[list[ dict ]]
    Commands: ClassVar[list[ Command ]]
    BuildingConfig: ClassVar[dict]

    _Service_instance: ClassVar[Any] = None
    _current_data: ClassVar[dict] = {}

    def task_prepare( self, arguments: dict ) -> bytes:
        for cmd in self.Commands:
            if arguments[ "Command" ] == cmd.Name:
                return cmd.job_generate( arguments )

        return b""

    def generate( self, config: dict ) -> None:
        pass

    def console_message( self, agent_id: str, type: str, message: str, output: str ) -> None:
        self._Service_instance.send(
            json.dumps(
                {
                    "Head": {
                        "Type": "Agent"
                    },
                    "Body": {
                        "Type"    : "AgentOutput",
                        "AgentID" : agent_id,
                        "Callback" : {
                            "Type"   : type,
                            "Message": message,
                            "Output" : output
                        }
                    }
                }
            )
        )

    def get_task_queue( self, AgentInfo: dict ) -> bytes:
        RandID = ''.join( random.choices( string.ascii_letters + string.digits, k=6 ) )

        self._Service_instance.send(
            json.dumps(
                {
                    "Head": {
                        "Type": "Agent"
                    },
                    "Body": {
                        "Type" :  "AgentTask",
                        "Agent":  AgentInfo,
                        "Task":   "Get",
                        "RandID": RandID
                    }
                }
            )
        )

        deadline = time.time() + 10
        while RandID not in self._current_data:
            if time.time() > deadline:
                return b""
            time.sleep( 0.05 )

        Tasks = self._current_data[ RandID ]
        del self._current_data[ RandID ]

        return Tasks

    def register( self, agent_header: dict, register_info: dict ):
        self._Service_instance.send(
            json.dumps(
                {
                    "Head": {
                        "Type": "Agent"
                    },
                    "Body": {
                        "Type": "AgentRegister",
                        "AgentHeader" : agent_header,
                        "RegisterInfo": register_info
                    }
                }
            )
        )

    def response( self, response: dict ) -> bytes:
        return b""

    def builder_send_message(self, client_id: str, msg_type: str, message: str):

        self._Service_instance.send(
            json.dumps(
                {
                    "Head": {
                        "Type": "Agent"
                    },
                    "Body": {
                        "ClientID": client_id,
                        "Type": "AgentBuild",
                        "Message": {
                            "Type": msg_type,
                            "Message": message
                        }
                    }
                }
            )
        )

    def builder_send_payload( self, client_id: str, filename: str, payload: bytes ):
        self._Service_instance.send(
            json.dumps(
                build_request("Agent", {
                    "ClientID": client_id,
                    "Type": "AgentBuild",
                    "Message": {
                        "FileName": filename,
                        "Payload": base64.b64encode(payload).decode('utf-8')
                    }
                })
            )
        )

    def get_dict( self ) -> dict:
        commands = []

        for command in self.Commands:
            commands.append( {
                "Name": command.Name,
                "Description": command.Description,
                "Help": command.Help,
                "NeedAdmin": command.NeedAdmin,
                "Mitr": command.Mitr,
                "Params": [
                    {
                        "Name": param.Name,
                        "IsFilePath": param.IsFilePath,
                        "IsOptional": param.IsOptional,
                    }
                    for param in command.Params
                ],
            } )

        return {
            "Name": self.Name,
            "MagicValue": hex( self.MagicValue ),
            "BuildingConfig": self.BuildingConfig,
            "Arch": self.Arch,
            "Formats": self.Formats,
            "Author": self.Author,
            "Description": self.Description,
            "Commands": commands
        }
