#!/usr/bin/env python3
import sys
import os
import json
import struct
import base64
import argparse
import re
from dataclasses import dataclass, field as dc_field
from typing import Optional, List, Dict, Any, Tuple, Set
from abc import ABC, abstractmethod

WIRE_VARINT = 0
WIRE_FIXED64 = 1
WIRE_LENGTH_DELIMITED = 2
WIRE_FIXED32 = 5

TYPE_MAP = {
    "int32": WIRE_VARINT, "int64": WIRE_VARINT, "uint32": WIRE_VARINT,
    "uint64": WIRE_VARINT, "sint32": WIRE_VARINT, "sint64": WIRE_VARINT,
    "bool": WIRE_VARINT, "enum": WIRE_VARINT,
    "fixed32": WIRE_FIXED32, "sfixed32": WIRE_FIXED32, "float": WIRE_FIXED32,
    "fixed64": WIRE_FIXED64, "sfixed64": WIRE_FIXED64, "double": WIRE_FIXED64,
    "string": WIRE_LENGTH_DELIMITED, "bytes": WIRE_LENGTH_DELIMITED,
    "message": WIRE_LENGTH_DELIMITED,
}

DEFAULT_VALUES = {
    "int32": 0, "int64": 0, "uint32": 0, "uint64": 0,
    "sint32": 0, "sint64": 0, "bool": False, "float": 0.0, "double": 0.0,
    "fixed32": 0, "sfixed32": 0, "fixed64": 0, "sfixed64": 0,
    "string": "", "bytes": b"", "enum": 0,
}

BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
BLUE = "\033[34m"
MAGENTA = "\033[35m"
CYAN = "\033[36m"
RESET = "\033[0m"


@dataclass
class EnumValue:
    name: str
    number: int


@dataclass
class EnumDef:
    name: str
    values: Dict[str, int] = dc_field(default_factory=dict)
    values_by_number: Dict[int, str] = dc_field(default_factory=dict)

    def add_value(self, name: str, number: int):
        self.values[name] = number
        self.values_by_number[number] = name


@dataclass
class OneofDef:
    name: str
    fields: Dict[int, FieldDef] = dc_field(default_factory=dict)
    fields_by_name: Dict[str, FieldDef] = dc_field(default_factory=dict)

    def add_field(self, f: FieldDef):
        self.fields[f.number] = f
        self.fields_by_name[f.name] = f


@dataclass
class MapFieldDef:
    key_type: str
    value_type: str


@dataclass
class FieldDef:
    name: str
    type_name: str
    number: int
    modifier: str  # required, optional, repeated
    default_value: Any = None
    packed: bool = False
    is_map: bool = False
    map_def: Optional[MapFieldDef] = None
    oneof_group: Optional[str] = None


@dataclass
class MessageDef:
    name: str
    fields: Dict[int, FieldDef] = dc_field(default_factory=dict)
    fields_by_name: Dict[str, FieldDef] = dc_field(default_factory=dict)
    nested_messages: Dict[str, 'MessageDef'] = dc_field(default_factory=dict)
    nested_enums: Dict[str, EnumDef] = dc_field(default_factory=dict)
    oneofs: Dict[str, OneofDef] = dc_field(default_factory=dict)
    reserved_ranges: List[Tuple[int, int]] = dc_field(default_factory=list)
    reserved_names: List[str] = dc_field(default_factory=list)

    def add_field(self, f: FieldDef):
        self.fields[f.number] = f
        self.fields_by_name[f.name] = f
        if f.oneof_group and f.oneof_group in self.oneofs:
            self.oneofs[f.oneof_group].add_field(f)


@dataclass
class RpcMethodDef:
    name: str
    request_type: str
    response_type: str
    client_streaming: bool = False
    server_streaming: bool = False


@dataclass
class ServiceDef:
    name: str
    methods: Dict[str, RpcMethodDef] = dc_field(default_factory=dict)

    def add_method(self, m: RpcMethodDef):
        self.methods[m.name] = m


@dataclass
class ProtoFile:
    filename: str
    syntax: str = "proto2"
    messages: Dict[str, MessageDef] = dc_field(default_factory=dict)
    enums: Dict[str, EnumDef] = dc_field(default_factory=dict)
    services: Dict[str, ServiceDef] = dc_field(default_factory=dict)
    imports: List[str] = dc_field(default_factory=list)

    def is_proto3(self) -> bool:
        return self.syntax == "proto3"


class ProtoParser:
    def __init__(self):
        self.token_patterns = [
            ('COMMENT_LINE', r'//[^\n]*'),
            ('COMMENT_BLOCK', r'/\*[\s\S]*?\*/'),
            ('STRING', r'"[^"]*"'),
            ('NUMBER', r'-?\d+'),
            ('FLOAT', r'-?\d+\.\d+'),
            ('IDENT', r'[a-zA-Z_][a-zA-Z0-9_]*'),
            ('LBRACE', r'\{'),
            ('RBRACE', r'\}'),
            ('LPAREN', r'\('),
            ('RPAREN', r'\)'),
            ('LBRACKET', r'\['),
            ('RBRACKET', r'\]'),
            ('SEMI', r';'),
            ('EQ', r'='),
            ('COMMA', r','),
            ('DOT', r'\.'),
            ('LT', r'<'),
            ('GT', r'>'),
            ('WS', r'\s+'),
        ]
        self.master_re = '|'.join(
            f'(?P<{name}>{pattern})'
            for name, pattern in self.token_patterns
        )

    def tokenize(self, text: str) -> List[Tuple[str, str]]:
        tokens = []
        for m in re.finditer(self.master_re, text):
            kind = m.lastgroup
            value = m.group()
            if kind in ('WS', 'COMMENT_LINE', 'COMMENT_BLOCK'):
                continue
            tokens.append((kind, value))
        return tokens

    def parse_file(self, filepath: str) -> ProtoFile:
        with open(filepath, 'r') as f:
            text = f.read()
        tokens = self.tokenize(text)
        proto_file = ProtoFile(filename=filepath)
        self._parse_tokens(tokens, 0, proto_file)
        self._resolve_imports(proto_file, os.path.dirname(os.path.abspath(filepath)))
        return proto_file

    def _resolve_imports(self, proto_file: ProtoFile, base_dir: str):
        for imp in list(proto_file.imports):
            imp_path = os.path.join(base_dir, imp)
            if os.path.exists(imp_path):
                imported = self.parse_file(imp_path)
                for name, msg in imported.messages.items():
                    if name not in proto_file.messages:
                        proto_file.messages[name] = msg
                for name, enum in imported.enums.items():
                    if name not in proto_file.enums:
                        proto_file.enums[name] = enum

    def _parse_tokens(self, tokens: List[Tuple[str, str]], pos: int, proto_file: ProtoFile) -> int:
        while pos < len(tokens):
            kind, value = tokens[pos]
            if kind == 'IDENT':
                if value == 'syntax':
                    pos = self._parse_syntax(tokens, pos, proto_file)
                elif value == 'package':
                    pos = self._skip_statement(tokens, pos)
                elif value == 'option':
                    pos = self._skip_statement(tokens, pos)
                elif value == 'import':
                    pos = self._parse_import(tokens, pos, proto_file)
                elif value == 'message':
                    pos = self._parse_message(tokens, pos, proto_file, proto_file.messages, proto_file.enums)
                elif value == 'enum':
                    pos = self._parse_enum(tokens, pos, proto_file.enums)
                elif value == 'service':
                    pos = self._parse_service(tokens, pos, proto_file)
                else:
                    pos += 1
            else:
                pos += 1
        return pos

    def _skip_statement(self, tokens, pos):
        while pos < len(tokens) and tokens[pos][1] != ';':
            pos += 1
        return pos + 1 if pos < len(tokens) else pos

    def _parse_syntax(self, tokens, pos, proto_file):
        pos += 1
        if pos < len(tokens) and tokens[pos][1] == '=':
            pos += 1
            if pos < len(tokens) and tokens[pos][0] == 'STRING':
                proto_file.syntax = tokens[pos][1].strip('"')
                pos += 1
        while pos < len(tokens) and tokens[pos][1] != ';':
            pos += 1
        return pos + 1 if pos < len(tokens) else pos

    def _parse_import(self, tokens, pos, proto_file):
        pos += 1
        if pos < len(tokens) and tokens[pos][0] == 'STRING':
            path = tokens[pos][1].strip('"')
            proto_file.imports.append(path)
            pos += 1
        while pos < len(tokens) and tokens[pos][1] != ';':
            pos += 1
        return pos + 1 if pos < len(tokens) else pos

    def _parse_message(self, tokens, pos, proto_file, msg_dict, enum_dict):
        pos += 1
        if pos >= len(tokens) or tokens[pos][0] != 'IDENT':
            return pos
        name = tokens[pos][1]
        pos += 1
        msg = MessageDef(name=name)
        if pos < len(tokens) and tokens[pos][1] == '{':
            pos += 1
            pos = self._parse_message_body(tokens, pos, msg, proto_file)
        msg_dict[name] = msg
        return pos

    def _parse_message_body(self, tokens, pos, msg: MessageDef, proto_file: ProtoFile):
        while pos < len(tokens):
            kind, value = tokens[pos]
            if value == '}':
                return pos + 1
            if kind == 'IDENT':
                if value == 'message':
                    pos = self._parse_message(tokens, pos, proto_file, msg.nested_messages, msg.nested_enums)
                elif value == 'enum':
                    pos = self._parse_enum(tokens, pos, msg.nested_enums)
                elif value in ('required', 'optional', 'repeated'):
                    pos = self._parse_field(tokens, pos, msg, value)
                elif value == 'map':
                    pos = self._parse_map_field(tokens, pos, msg)
                elif value == 'oneof':
                    pos = self._parse_oneof(tokens, pos, msg, proto_file)
                elif value == 'reserved':
                    pos = self._parse_reserved(tokens, pos, msg)
                elif value in ('extensions', 'option'):
                    pos = self._skip_statement(tokens, pos)
                elif value == 'syntax':
                    pos = self._skip_statement(tokens, pos)
                else:
                    modifier = 'optional' if proto_file.is_proto3() else 'optional'
                    pos = self._parse_field(tokens, pos, msg, modifier, has_modifier=False)
            else:
                pos += 1
        return pos

    def _parse_field(self, tokens, pos, msg: MessageDef, modifier: str, has_modifier: bool = True):
        if has_modifier:
            pos += 1
        type_parts = []
        while pos < len(tokens) and tokens[pos][0] == 'IDENT':
            type_parts.append(tokens[pos][1])
            pos += 1
            if pos < len(tokens) and tokens[pos][1] == '.':
                type_parts.append('.')
                pos += 1
            else:
                break
        if not type_parts:
            return pos
        type_name = ''.join(type_parts)
        if pos >= len(tokens) or tokens[pos][0] != 'IDENT':
            return pos
        field_name = tokens[pos][1]
        pos += 1
        if pos >= len(tokens) or tokens[pos][1] != '=':
            return pos
        pos += 1
        if pos >= len(tokens) or tokens[pos][0] != 'NUMBER':
            return pos
        field_number = int(tokens[pos][1])
        pos += 1
        default_value = None
        packed = False
        if pos < len(tokens) and tokens[pos][1] == '[':
            pos += 1
            while pos < len(tokens) and tokens[pos][1] != ']':
                if tokens[pos][0] == 'IDENT' and tokens[pos][1] == 'default':
                    pos += 1
                    if pos < len(tokens) and tokens[pos][1] == '=':
                        pos += 1
                        if pos < len(tokens):
                            dv = tokens[pos][1]
                            if dv == 'true':
                                default_value = True
                            elif dv == 'false':
                                default_value = False
                            elif tokens[pos][0] == 'NUMBER':
                                default_value = int(dv)
                            elif tokens[pos][0] == 'FLOAT':
                                default_value = float(dv)
                            elif tokens[pos][0] == 'STRING':
                                default_value = dv.strip('"')
                            elif tokens[pos][0] == 'IDENT':
                                default_value = dv
                            pos += 1
                elif tokens[pos][0] == 'IDENT' and tokens[pos][1] == 'packed':
                    pos += 1
                    if pos < len(tokens) and tokens[pos][1] == '=':
                        pos += 1
                        if pos < len(tokens):
                            packed = tokens[pos][1] == 'true'
                            pos += 1
                else:
                    pos += 1
            if pos < len(tokens) and tokens[pos][1] == ']':
                pos += 1
        if pos < len(tokens) and tokens[pos][1] == ';':
            pos += 1
        fd = FieldDef(
            name=field_name, type_name=type_name, number=field_number,
            modifier=modifier, default_value=default_value, packed=packed,
        )
        msg.add_field(fd)
        return pos

    def _parse_enum(self, tokens, pos, enum_dict):
        pos += 1
        if pos >= len(tokens) or tokens[pos][0] != 'IDENT':
            return pos
        name = tokens[pos][1]
        pos += 1
        enum_def = EnumDef(name=name)
        if pos < len(tokens) and tokens[pos][1] == '{':
            pos += 1
            while pos < len(tokens) and tokens[pos][1] != '}':
                if tokens[pos][0] == 'IDENT':
                    ename = tokens[pos][1]
                    pos += 1
                    if pos < len(tokens) and tokens[pos][1] == '=':
                        pos += 1
                        if pos < len(tokens) and tokens[pos][0] == 'NUMBER':
                            enum_def.add_value(ename, int(tokens[pos][1]))
                            pos += 1
                    while pos < len(tokens) and tokens[pos][1] != ';' and tokens[pos][1] != '}':
                        pos += 1
                    if pos < len(tokens) and tokens[pos][1] == ';':
                        pos += 1
                elif tokens[pos][0] == 'IDENT' and tokens[pos][1] == 'option':
                    pos = self._skip_statement(tokens, pos)
                else:
                    pos += 1
            if pos < len(tokens) and tokens[pos][1] == '}':
                pos += 1
        enum_dict[name] = enum_def
        return pos

    def _parse_map_field(self, tokens, pos, msg: MessageDef):
        pos += 1
        if pos < len(tokens) and tokens[pos][1] == '<':
            pos += 1
            key_type = ''
            if pos < len(tokens) and tokens[pos][0] == 'IDENT':
                key_type = tokens[pos][1]
                pos += 1
            if pos < len(tokens) and tokens[pos][1] == ',':
                pos += 1
            value_type = ''
            if pos < len(tokens) and tokens[pos][0] == 'IDENT':
                value_type = tokens[pos][1]
                pos += 1
            if pos < len(tokens) and tokens[pos][1] == '>':
                pos += 1
            if pos < len(tokens) and tokens[pos][0] == 'IDENT':
                field_name = tokens[pos][1]
                pos += 1
                if pos < len(tokens) and tokens[pos][1] == '=':
                    pos += 1
                    if pos < len(tokens) and tokens[pos][0] == 'NUMBER':
                        field_number = int(tokens[pos][1])
                        pos += 1
                        while pos < len(tokens) and tokens[pos][1] != ';':
                            pos += 1
                        if pos < len(tokens) and tokens[pos][1] == ';':
                            pos += 1
                        fd = FieldDef(
                            name=field_name, type_name='map', number=field_number,
                            modifier='repeated', is_map=True,
                            map_def=MapFieldDef(key_type=key_type, value_type=value_type),
                        )
                        msg.add_field(fd)
        return pos

    def _parse_oneof(self, tokens, pos, msg: MessageDef, proto_file: ProtoFile):
        pos += 1
        if pos < len(tokens) and tokens[pos][0] == 'IDENT':
            oneof_name = tokens[pos][1]
            pos += 1
            oneof_def = OneofDef(name=oneof_name)
            msg.oneofs[oneof_name] = oneof_def
            if pos < len(tokens) and tokens[pos][1] == '{':
                pos += 1
                while pos < len(tokens) and tokens[pos][1] != '}':
                    kind, value = tokens[pos]
                    if kind == 'IDENT' and value not in ('option',):
                        if value == 'repeated':
                            pos = self._parse_field(tokens, pos, msg, value)
                        else:
                            saved_pos = pos
                            type_parts = []
                            while pos < len(tokens) and tokens[pos][0] == 'IDENT':
                                type_parts.append(tokens[pos][1])
                                pos += 1
                                if pos < len(tokens) and tokens[pos][1] == '.':
                                    type_parts.append('.')
                                    pos += 1
                                else:
                                    break
                            type_name = ''.join(type_parts)
                            if pos < len(tokens) and tokens[pos][0] == 'IDENT':
                                field_name = tokens[pos][1]
                                pos += 1
                                if pos < len(tokens) and tokens[pos][1] == '=':
                                    pos += 1
                                    if pos < len(tokens) and tokens[pos][0] == 'NUMBER':
                                        field_number = int(tokens[pos][1])
                                        pos += 1
                                        while pos < len(tokens) and tokens[pos][1] != ';':
                                            pos += 1
                                        if pos < len(tokens) and tokens[pos][1] == ';':
                                            pos += 1
                                        fd = FieldDef(
                                            name=field_name, type_name=type_name,
                                            number=field_number, modifier='optional',
                                            oneof_group=oneof_name,
                                        )
                                        msg.add_field(fd)
                                    else:
                                        pos = saved_pos
                                        pos += 1
                                else:
                                    pos = saved_pos
                                    pos += 1
                            else:
                                pos = saved_pos
                                pos += 1
                    else:
                        pos += 1
                if pos < len(tokens) and tokens[pos][1] == '}':
                    pos += 1
        return pos

    def _parse_reserved(self, tokens, pos, msg: MessageDef):
        pos += 1
        while pos < len(tokens) and tokens[pos][1] != ';':
            kind, value = tokens[pos]
            if kind == 'NUMBER':
                start = int(value)
                end = start
                pos += 1
                if pos < len(tokens) and tokens[pos][1] == 'to':
                    pos += 1
                    if pos < len(tokens) and tokens[pos][0] == 'NUMBER':
                        end = int(tokens[pos][1])
                        pos += 1
                    elif pos < len(tokens) and tokens[pos][0] == 'IDENT' and tokens[pos][1] == 'max':
                        end = 536870911
                        pos += 1
                msg.reserved_ranges.append((start, end))
            elif kind == 'STRING':
                msg.reserved_names.append(value.strip('"'))
                pos += 1
            elif value == ',':
                pos += 1
            else:
                pos += 1
        if pos < len(tokens) and tokens[pos][1] == ';':
            pos += 1
        return pos

    def _parse_service(self, tokens, pos, proto_file: ProtoFile):
        pos += 1
        if pos < len(tokens) and tokens[pos][0] == 'IDENT':
            name = tokens[pos][1]
            pos += 1
            service = ServiceDef(name=name)
            if pos < len(tokens) and tokens[pos][1] == '{':
                pos += 1
                while pos < len(tokens) and tokens[pos][1] != '}':
                    kind, value = tokens[pos]
                    if kind == 'IDENT' and value == 'rpc':
                        pos = self._parse_rpc_method(tokens, pos, service)
                    elif kind == 'IDENT' and value == 'option':
                        pos = self._skip_statement(tokens, pos)
                    else:
                        pos += 1
                if pos < len(tokens) and tokens[pos][1] == '}':
                    pos += 1
            proto_file.services[name] = service
        return pos

    def _parse_rpc_method(self, tokens, pos, service: ServiceDef):
        pos += 1
        if pos < len(tokens) and tokens[pos][0] == 'IDENT':
            method_name = tokens[pos][1]
            pos += 1
            if pos < len(tokens) and tokens[pos][1] == '(':
                pos += 1
                client_streaming = False
                if pos < len(tokens) and tokens[pos][0] == 'IDENT' and tokens[pos][1] == 'stream':
                    client_streaming = True
                    pos += 1
                request_type = ''
                type_parts = []
                while pos < len(tokens) and tokens[pos][0] == 'IDENT':
                    type_parts.append(tokens[pos][1])
                    pos += 1
                    if pos < len(tokens) and tokens[pos][1] == '.':
                        type_parts.append('.')
                        pos += 1
                    else:
                        break
                request_type = ''.join(type_parts)
                if pos < len(tokens) and tokens[pos][1] == ')':
                    pos += 1
                    if pos < len(tokens) and tokens[pos][0] == 'IDENT' and tokens[pos][1] == 'returns':
                        pos += 1
                        if pos < len(tokens) and tokens[pos][1] == '(':
                            pos += 1
                            server_streaming = False
                            if pos < len(tokens) and tokens[pos][0] == 'IDENT' and tokens[pos][1] == 'stream':
                                server_streaming = True
                                pos += 1
                            response_type = ''
                            type_parts = []
                            while pos < len(tokens) and tokens[pos][0] == 'IDENT':
                                type_parts.append(tokens[pos][1])
                                pos += 1
                                if pos < len(tokens) and tokens[pos][1] == '.':
                                    type_parts.append('.')
                                    pos += 1
                                else:
                                    break
                            response_type = ''.join(type_parts)
                            if pos < len(tokens) and tokens[pos][1] == ')':
                                pos += 1
                                while pos < len(tokens) and tokens[pos][1] != ';' and tokens[pos][1] != '{':
                                    pos += 1
                                if pos < len(tokens) and tokens[pos][1] == '{':
                                    brace_count = 1
                                    pos += 1
                                    while pos < len(tokens) and brace_count > 0:
                                        if tokens[pos][1] == '{':
                                            brace_count += 1
                                        elif tokens[pos][1] == '}':
                                            brace_count -= 1
                                        pos += 1
                                elif pos < len(tokens) and tokens[pos][1] == ';':
                                    pos += 1
                                method = RpcMethodDef(
                                    name=method_name,
                                    request_type=request_type,
                                    response_type=response_type,
                                    client_streaming=client_streaming,
                                    server_streaming=server_streaming,
                                )
                                service.add_method(method)
        return pos


class WireEncoder:
    @staticmethod
    def encode_varint(value: int) -> bytes:
        if value < 0:
            value = value & 0xFFFFFFFFFFFFFFFF
        result = bytearray()
        while value > 0x7F:
            result.append((value & 0x7F) | 0x80)
            value >>= 7
        result.append(value & 0x7F)
        return bytes(result)

    @staticmethod
    def encode_signed_varint(value: int) -> bytes:
        if value < 0:
            value = ((-value) << 1) - 1
        else:
            value = value << 1
        return WireEncoder.encode_varint(value)

    @staticmethod
    def encode_tag(field_number: int, wire_type: int) -> bytes:
        return WireEncoder.encode_varint((field_number << 3) | wire_type)

    @staticmethod
    def encode_fixed32(value: float, fmt: str = '<f') -> bytes:
        return struct.pack(fmt, value)

    @staticmethod
    def encode_fixed64(value: float, fmt: str = '<d') -> bytes:
        return struct.pack(fmt, value)

    @staticmethod
    def encode_length_delimited(data: bytes) -> bytes:
        return WireEncoder.encode_varint(len(data)) + data


class WireDecoder:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def has_data(self) -> bool:
        return self.pos < len(self.data)

    def read_varint(self) -> int:
        result = 0
        shift = 0
        while self.pos < len(self.data):
            b = self.data[self.pos]
            self.pos += 1
            result |= (b & 0x7F) << shift
            if (b & 0x80) == 0:
                return result
            shift += 7
        return result

    def read_signed_varint(self) -> int:
        raw = self.read_varint()
        if raw & 1:
            return -((raw + 1) >> 1)
        return raw >> 1

    def read_tag(self) -> Tuple[int, int]:
        v = self.read_varint()
        return v >> 3, v & 0x07

    def read_fixed32(self) -> bytes:
        d = self.data[self.pos:self.pos + 4]
        self.pos += 4
        return d

    def read_fixed64(self) -> bytes:
        d = self.data[self.pos:self.pos + 8]
        self.pos += 8
        return d

    def read_length_delimited(self) -> bytes:
        length = self.read_varint()
        d = self.data[self.pos:self.pos + length]
        self.pos += length
        return d

    def skip_field(self, wire_type: int):
        if wire_type == WIRE_VARINT:
            self.read_varint()
        elif wire_type == WIRE_FIXED64:
            self.read_fixed64()
        elif wire_type == WIRE_LENGTH_DELIMITED:
            self.read_length_delimited()
        elif wire_type == WIRE_FIXED32:
            self.read_fixed32()
        else:
            raise ValueError(f"Unknown wire type: {wire_type}")


class ProtoEncoder:
    def __init__(self, proto_file: ProtoFile):
        self.proto_file = proto_file
        self.encoder = WireEncoder()

    def encode(self, message_name: str, data: dict) -> bytes:
        msg_def = self._resolve_message(message_name)
        if msg_def is None:
            raise ValueError(f"Message type '{message_name}' not found")
        return self._encode_message(msg_def, data)

    def _resolve_message(self, name: str) -> Optional[MessageDef]:
        if name in self.proto_file.messages:
            return self.proto_file.messages[name]
        for msg in self.proto_file.messages.values():
            found = self._find_nested_message(msg, name)
            if found:
                return found
        return None

    def _find_nested_message(self, msg: MessageDef, name: str) -> Optional[MessageDef]:
        if name in msg.nested_messages:
            return msg.nested_messages[name]
        for nested in msg.nested_messages.values():
            found = self._find_nested_message(nested, name)
            if found:
                return found
        return None

    def _resolve_enum(self, name: str) -> Optional[EnumDef]:
        if name in self.proto_file.enums:
            return self.proto_file.enums[name]
        for msg in self.proto_file.messages.values():
            found = self._find_nested_enum(msg, name)
            if found:
                return found
        return None

    def _find_nested_enum(self, msg: MessageDef, name: str) -> Optional[EnumDef]:
        if name in msg.nested_enums:
            return msg.nested_enums[name]
        for nested in msg.nested_messages.values():
            found = self._find_nested_enum(nested, name)
            if found:
                return found
        return None

    def _get_field_wire_type(self, field: FieldDef) -> int:
        type_name = field.type_name
        enum_def = self._resolve_enum(type_name)
        if enum_def is not None:
            return WIRE_VARINT
        nested_msg = self._resolve_message(type_name)
        if nested_msg is not None:
            return WIRE_LENGTH_DELIMITED
        if type_name in TYPE_MAP:
            return TYPE_MAP[type_name]
        raise ValueError(f"Unknown type: {type_name}")

    def _encode_message(self, msg_def: MessageDef, data: dict) -> bytes:
        result = bytearray()
        for field_num in sorted(msg_def.fields.keys()):
            fd = msg_def.fields[field_num]
            if fd.name not in data:
                continue
            value = data[fd.name]

            if fd.is_map and fd.map_def is not None:
                if isinstance(value, dict):
                    for k, v in value.items():
                        entry_bytes = bytearray()
                        key_fd = FieldDef(name='key', type_name=fd.map_def.key_type,
                                         number=1, modifier='optional')
                        val_fd = FieldDef(name='value', type_name=fd.map_def.value_type,
                                         number=2, modifier='optional')
                        entry_bytes += self._encode_field(key_fd, k)
                        entry_bytes += self._encode_field(val_fd, v)
                        result += self.encoder.encode_tag(fd.number, WIRE_LENGTH_DELIMITED)
                        result += self.encoder.encode_length_delimited(bytes(entry_bytes))
                continue

            if self.proto_file.is_proto3() and fd.modifier != 'repeated' and fd.oneof_group is None:
                default_val = DEFAULT_VALUES.get(fd.type_name)
                if default_val is not None and value == default_val:
                    continue

            if fd.modifier == 'repeated':
                if fd.packed and self._is_packable(fd):
                    packed_bytes = self._encode_packed(fd, value)
                    result += self.encoder.encode_tag(fd.number, WIRE_LENGTH_DELIMITED)
                    result += self.encoder.encode_length_delimited(packed_bytes)
                else:
                    for item in value:
                        result += self._encode_field(fd, item)
            else:
                result += self._encode_field(fd, value)
        return bytes(result)

    def _is_packable(self, fd: FieldDef) -> bool:
        wt = self._get_field_wire_type(fd)
        return wt in (WIRE_VARINT, WIRE_FIXED32, WIRE_FIXED64)

    def _encode_packed(self, fd: FieldDef, values: list) -> bytes:
        result = bytearray()
        for v in values:
            result += self._encode_scalar(fd.type_name, v)
        return bytes(result)

    def _encode_field(self, fd: FieldDef, value) -> bytes:
        wire_type = self._get_field_wire_type(fd)
        result = self.encoder.encode_tag(fd.number, wire_type)
        result += self._encode_value(fd.type_name, wire_type, value)
        return result

    def _encode_value(self, type_name: str, wire_type: int, value) -> bytes:
        enum_def = self._resolve_enum(type_name)
        if enum_def is not None:
            if isinstance(value, str):
                if value in enum_def.values:
                    int_val = enum_def.values[value]
                else:
                    raise ValueError(f"Unknown enum value: {value}")
            else:
                int_val = int(value)
            return self.encoder.encode_varint(int_val)

        nested_msg = self._resolve_message(type_name)
        if nested_msg is not None:
            msg_bytes = self._encode_message(nested_msg, value)
            return self.encoder.encode_length_delimited(msg_bytes)

        return self._encode_scalar(type_name, value)

    def _encode_scalar(self, type_name: str, value) -> bytes:
        if type_name in ("int32", "int64"):
            return self.encoder.encode_varint(int(value))
        elif type_name in ("uint32", "uint64"):
            return self.encoder.encode_varint(int(value))
        elif type_name == "sint32":
            return self.encoder.encode_signed_varint(int(value))
        elif type_name == "sint64":
            return self.encoder.encode_signed_varint(int(value))
        elif type_name == "bool":
            return self.encoder.encode_varint(1 if value else 0)
        elif type_name == "float":
            return self.encoder.encode_fixed32(float(value), '<f')
        elif type_name == "double":
            return self.encoder.encode_fixed64(float(value), '<d')
        elif type_name in ("fixed32", "sfixed32"):
            fmt = '<I' if type_name == 'fixed32' else '<i'
            return struct.pack(fmt, int(value))
        elif type_name in ("fixed64", "sfixed64"):
            fmt = '<Q' if type_name == 'fixed64' else '<q'
            return struct.pack(fmt, int(value))
        elif type_name == "string":
            encoded = value.encode('utf-8') if isinstance(value, str) else value
            return self.encoder.encode_length_delimited(encoded)
        elif type_name == "bytes":
            if isinstance(value, str):
                raw = base64.b64decode(value)
            elif isinstance(value, bytes):
                raw = value
            else:
                raw = bytes(value)
            return self.encoder.encode_length_delimited(raw)
        else:
            raise ValueError(f"Unknown scalar type: {type_name}")


class ProtoDecoder:
    def __init__(self, proto_file: ProtoFile):
        self.proto_file = proto_file

    def decode(self, message_name: str, data: bytes) -> dict:
        msg_def = self._resolve_message(message_name)
        if msg_def is None:
            raise ValueError(f"Message type '{message_name}' not found")
        decoder = WireDecoder(data)
        return self._decode_message(decoder, msg_def)

    def decode_raw(self, data: bytes) -> list:
        decoder = WireDecoder(data)
        result = []
        while decoder.has_data():
            field_number, wire_type = decoder.read_tag()
            raw_value = self._read_raw_value(decoder, wire_type)
            result.append({
                "field_number": field_number,
                "wire_type": wire_type,
                "value": raw_value,
            })
        return result

    def _resolve_message(self, name: str) -> Optional[MessageDef]:
        if name in self.proto_file.messages:
            return self.proto_file.messages[name]
        for msg in self.proto_file.messages.values():
            found = self._find_nested_message(msg, name)
            if found:
                return found
        return None

    def _find_nested_message(self, msg: MessageDef, name: str) -> Optional[MessageDef]:
        if name in msg.nested_messages:
            return msg.nested_messages[name]
        for nested in msg.nested_messages.values():
            found = self._find_nested_message(nested, name)
            if found:
                return found
        return None

    def _resolve_enum(self, name: str) -> Optional[EnumDef]:
        if name in self.proto_file.enums:
            return self.proto_file.enums[name]
        for msg in self.proto_file.messages.values():
            found = self._find_nested_enum(msg, name)
            if found:
                return found
        return None

    def _find_nested_enum(self, msg: MessageDef, name: str) -> Optional[EnumDef]:
        if name in msg.nested_enums:
            return msg.nested_enums[name]
        for nested in msg.nested_messages.values():
            found = self._find_nested_enum(nested, name)
            if found:
                return found
        return None

    def _read_raw_value(self, decoder: WireDecoder, wire_type: int) -> Any:
        if wire_type == WIRE_VARINT:
            return decoder.read_varint()
        elif wire_type == WIRE_FIXED64:
            return decoder.read_fixed64().hex()
        elif wire_type == WIRE_LENGTH_DELIMITED:
            data = decoder.read_length_delimited()
            try:
                return data.decode('utf-8')
            except UnicodeDecodeError:
                return data.hex()
        elif wire_type == WIRE_FIXED32:
            return decoder.read_fixed32().hex()
        else:
            decoder.skip_field(wire_type)
            return None

    def _decode_message(self, decoder: WireDecoder, msg_def: MessageDef) -> dict:
        result = {}
        repeated_fields = {}
        map_fields = {}
        while decoder.has_data():
            field_number, wire_type = decoder.read_tag()
            fd = msg_def.fields.get(field_number)
            if fd is None:
                raw_val = self._read_raw_value(decoder, wire_type)
                result[f"unknown_field_{field_number}"] = raw_val
                continue

            if fd.is_map and fd.map_def is not None:
                if fd.name not in map_fields:
                    map_fields[fd.name] = {}
                entry_data = decoder.read_length_delimited()
                entry_decoder = WireDecoder(entry_data)
                key = None
                val = None
                while entry_decoder.has_data():
                    efn, ewt = entry_decoder.read_tag()
                    if efn == 1:
                        key_fd = FieldDef(name='key', type_name=fd.map_def.key_type,
                                         number=1, modifier='optional')
                        key = self._decode_field_value(key_fd, ewt, entry_decoder)
                    elif efn == 2:
                        val_fd = FieldDef(name='value', type_name=fd.map_def.value_type,
                                         number=2, modifier='optional')
                        val = self._decode_field_value(val_fd, ewt, entry_decoder)
                    else:
                        entry_decoder.skip_field(ewt)
                if key is not None:
                    map_fields[fd.name][key] = val
                continue

            if fd.modifier == 'repeated' and wire_type == WIRE_LENGTH_DELIMITED and fd.packed and self._is_packable(fd):
                if fd.name not in repeated_fields:
                    repeated_fields[fd.name] = []
                packed_data = decoder.read_length_delimited()
                packed_decoder = WireDecoder(packed_data)
                while packed_decoder.has_data():
                    item = self._decode_scalar(fd.type_name, packed_decoder)
                    repeated_fields[fd.name].append(item)
            else:
                value = self._decode_field_value(fd, wire_type, decoder)
                if fd.modifier == 'repeated':
                    if fd.name not in repeated_fields:
                        repeated_fields[fd.name] = []
                    repeated_fields[fd.name].append(value)
                else:
                    result[fd.name] = value
        result.update(repeated_fields)
        result.update(map_fields)

        for field_num, fd in msg_def.fields.items():
            if fd.name not in result:
                if fd.modifier == 'optional' and fd.default_value is not None:
                    result[fd.name] = fd.default_value
                elif fd.modifier == 'optional' and fd.default_value is None:
                    default = DEFAULT_VALUES.get(fd.type_name)
                    if default is not None:
                        result[fd.name] = default
                elif self.proto_file.is_proto3() and fd.oneof_group is None and not fd.is_map:
                    default = DEFAULT_VALUES.get(fd.type_name)
                    if default is not None:
                        result[fd.name] = default
        return result

    def _is_packable(self, fd: FieldDef) -> bool:
        type_name = fd.type_name
        enum_def = self._resolve_enum(type_name)
        if enum_def is not None:
            return True
        if type_name in TYPE_MAP:
            return TYPE_MAP[type_name] in (WIRE_VARINT, WIRE_FIXED32, WIRE_FIXED64)
        return False

    def _decode_field_value(self, fd: FieldDef, wire_type: int, decoder: WireDecoder) -> Any:
        type_name = fd.type_name
        enum_def = self._resolve_enum(type_name)
        if enum_def is not None:
            raw = decoder.read_varint()
            name = enum_def.values_by_number.get(raw)
            return name if name else raw
        nested_msg = self._resolve_message(type_name)
        if nested_msg is not None:
            msg_bytes = decoder.read_length_delimited()
            sub_decoder = WireDecoder(msg_bytes)
            return self._decode_message(sub_decoder, nested_msg)
        return self._decode_scalar(type_name, decoder)

    def _decode_scalar(self, type_name: str, decoder: WireDecoder) -> Any:
        if type_name in ("int32", "int64"):
            v = decoder.read_varint()
            if type_name == "int32" and v >= 0x80000000:
                v -= 0x100000000
            if type_name == "int64" and v >= 0x8000000000000000:
                v -= 0x10000000000000000
            return v
        elif type_name in ("uint32", "uint64"):
            return decoder.read_varint()
        elif type_name == "sint32":
            return decoder.read_signed_varint()
        elif type_name == "sint64":
            return decoder.read_signed_varint()
        elif type_name == "bool":
            return bool(decoder.read_varint())
        elif type_name == "float":
            return struct.unpack('<f', decoder.read_fixed32())[0]
        elif type_name == "double":
            return struct.unpack('<d', decoder.read_fixed64())[0]
        elif type_name in ("fixed32", "sfixed32"):
            fmt = '<I' if type_name == 'fixed32' else '<i'
            return struct.unpack(fmt, decoder.read_fixed32())[0]
        elif type_name in ("fixed64", "sfixed64"):
            fmt = '<Q' if type_name == 'fixed64' else '<q'
            return struct.unpack(fmt, decoder.read_fixed64())[0]
        elif type_name == "string":
            return decoder.read_length_delimited().decode('utf-8')
        elif type_name == "bytes":
            return base64.b64encode(decoder.read_length_delimited()).decode('ascii')
        else:
            return decoder.read_varint()


class TreeFormatter:
    WIRE_TYPE_NAMES = {
        WIRE_VARINT: "varint",
        WIRE_FIXED64: "fixed64",
        WIRE_LENGTH_DELIMITED: "length-delimited",
        WIRE_FIXED32: "fixed32",
    }

    def format_raw(self, raw_fields: list, use_color: bool = True) -> str:
        lines = []
        for f in raw_fields:
            fn = f["field_number"]
            wt = f["wire_type"]
            wt_name = self.WIRE_TYPE_NAMES.get(wt, f"unknown({wt})")
            val = f["value"]
            if use_color:
                fn_str = f"{CYAN}{fn}{RESET}"
                wt_str = f"{YELLOW}{wt_name}{RESET}"
                val_str = f"{GREEN}{val}{RESET}"
            else:
                fn_str = str(fn)
                wt_str = wt_name
                val_str = str(val)
            lines.append(f"  field {fn_str} | wire_type={wt_str} | value={val_str}")
        return "\n".join(lines)

    def format_message(self, msg_def: Optional[MessageDef], data: dict, indent: int = 0, use_color: bool = True) -> str:
        lines = []
        prefix = "  " * indent
        for key, value in data.items():
            fd = msg_def.fields_by_name.get(key) if msg_def else None
            type_name = fd.type_name if fd else None
            if isinstance(value, list):
                if use_color:
                    key_str = f"{CYAN}{key}{RESET}"
                    bracket = f"{DIM}[]{RESET}"
                else:
                    key_str = key
                    bracket = "[]"
                lines.append(f"{prefix}{key_str} {bracket}:")
                for i, item in enumerate(value):
                    if isinstance(item, dict):
                        item_str = self._format_value(item, indent + 2, use_color, fd)
                        if use_color:
                            idx = f"{DIM}[{i}]{RESET}"
                        else:
                            idx = f"[{i}]"
                        lines.append(f"{prefix}  {idx} {item_str}")
                    else:
                        item_str = self._format_scalar_display(item, use_color, type_name)
                        if use_color:
                            idx = f"{DIM}[{i}]{RESET}"
                        else:
                            idx = f"[{i}]"
                        lines.append(f"{prefix}  {idx} {item_str}")
            elif isinstance(value, dict):
                if use_color:
                    key_str = f"{MAGENTA}{key}{RESET} {{"
                else:
                    key_str = f"{key} {{"
                lines.append(f"{prefix}{key_str}")
                nested_msg_def = self._get_nested_msg_def(fd) if fd else None
                lines.append(self.format_message(nested_msg_def, value, indent + 1, use_color))
                lines.append(f"{prefix}}}")
            else:
                val_str = self._format_scalar_display(value, use_color, type_name)
                if use_color:
                    key_str = f"{CYAN}{key}{RESET}"
                else:
                    key_str = key
                lines.append(f"{prefix}{key_str}: {val_str}")
        return "\n".join(lines)

    def _get_nested_msg_def(self, fd: FieldDef) -> Optional[MessageDef]:
        return None

    def _format_value(self, value, indent, use_color, fd=None):
        if isinstance(value, dict):
            nested_msg_def = self._get_nested_msg_def(fd) if fd else None
            return "\n" + self.format_message(nested_msg_def, value, indent, use_color)
        type_name = fd.type_name if fd else None
        return self._format_scalar_display(value, use_color, type_name)

    def _format_scalar_display(self, value, use_color: bool, type_name: str = None) -> str:
        if isinstance(value, bool):
            if use_color:
                return f"{YELLOW}{'true' if value else 'false'}{RESET}"
            return 'true' if value else 'false'
        if isinstance(value, int):
            if use_color:
                return f"{GREEN}{value}{RESET}"
            return str(value)
        if isinstance(value, float):
            if use_color:
                return f"{GREEN}{value}{RESET}"
            return str(value)
        if isinstance(value, str):
            if type_name == "bytes":
                try:
                    raw = base64.b64decode(value)
                    hex_str = raw.hex()
                    ascii_str = "".join(
                        chr(b) if 32 <= b < 127 else "."
                        for b in raw
                    )
                    if use_color:
                        return f'{BLUE}"{value}"{RESET} (hex: {MAGENTA}{hex_str}{RESET} | ascii: {MAGENTA}{ascii_str}{RESET})'
                    return f'"{value}" (hex: {hex_str} | ascii: {ascii_str})'
                except Exception:
                    pass
            if use_color:
                return f'{BLUE}"{value}"{RESET}'
            return f'"{value}"'
        return str(value)

    def _looks_like_base64(self, s: str) -> bool:
        if len(s) < 4 or len(s) % 4 != 0:
            return False
        try:
            base64.b64decode(s)
            return True
        except Exception:
            return False


class ProtoValidator:
    def __init__(self, proto_file: ProtoFile):
        self.proto_file = proto_file
        self.errors: List[str] = []

    def validate(self, message_name: str, data: dict) -> List[str]:
        self.errors = []
        msg_def = self._resolve_message(message_name)
        if msg_def is None:
            return [f"Message type '{message_name}' not found"]
        self._validate_message(msg_def, data, "")
        return self.errors

    def _resolve_message(self, name: str) -> Optional[MessageDef]:
        if name in self.proto_file.messages:
            return self.proto_file.messages[name]
        for msg in self.proto_file.messages.values():
            found = self._find_nested_message(msg, name)
            if found:
                return found
        return None

    def _find_nested_message(self, msg: MessageDef, name: str) -> Optional[MessageDef]:
        if name in msg.nested_messages:
            return msg.nested_messages[name]
        for nested in msg.nested_messages.values():
            found = self._find_nested_message(nested, name)
            if found:
                return found
        return None

    def _resolve_enum(self, name: str) -> Optional[EnumDef]:
        if name in self.proto_file.enums:
            return self.proto_file.enums[name]
        for msg in self.proto_file.messages.values():
            found = self._find_nested_enum(msg, name)
            if found:
                return found
        return None

    def _find_nested_enum(self, msg: MessageDef, name: str) -> Optional[EnumDef]:
        if name in msg.nested_enums:
            return msg.nested_enums[name]
        for nested in msg.nested_messages.values():
            found = self._find_nested_enum(nested, name)
            if found:
                return found
        return None

    def _validate_message(self, msg_def: MessageDef, data: dict, path: str):
        for field_num, fd in msg_def.fields.items():
            field_path = f"{path}.{fd.name}" if path else fd.name
            if fd.modifier == 'required' and fd.name not in data:
                self.errors.append(f"Missing required field: {field_path}")
                continue
            if fd.name not in data:
                continue
            value = data[fd.name]
            if fd.modifier == 'repeated':
                if not isinstance(value, list):
                    self.errors.append(f"Expected list for repeated field: {field_path}")
                else:
                    for i, item in enumerate(value):
                        self._validate_field_value(fd, item, f"{field_path}[{i}]")
            else:
                self._validate_field_value(fd, value, field_path)
        for key in data:
            if key not in msg_def.fields_by_name:
                field_path = f"{path}.{key}" if path else key
                self.errors.append(f"Unknown field: {field_path}")

    def _validate_field_value(self, fd: FieldDef, value, path: str):
        type_name = fd.type_name
        enum_def = self._resolve_enum(type_name)
        if enum_def is not None:
            if isinstance(value, str):
                if value not in enum_def.values:
                    self.errors.append(f"Invalid enum value '{value}' for field: {path} (valid: {list(enum_def.values.keys())})")
            elif isinstance(value, int):
                if value not in enum_def.values_by_number:
                    self.errors.append(f"Invalid enum number {value} for field: {path}")
            return
        nested_msg = self._resolve_message(type_name)
        if nested_msg is not None:
            if not isinstance(value, dict):
                self.errors.append(f"Expected object for message field: {path}")
            else:
                self._validate_message(nested_msg, value, path)
            return
        if type_name in ("int32", "int64", "uint32", "uint64", "sint32", "sint64",
                         "fixed32", "sfixed32", "fixed64", "sfixed64"):
            if not isinstance(value, int) and not isinstance(value, float):
                self.errors.append(f"Expected integer for field: {path}, got {type(value).__name__}")
        elif type_name == "bool":
            if not isinstance(value, bool):
                self.errors.append(f"Expected boolean for field: {path}")
        elif type_name in ("float", "double"):
            if not isinstance(value, (int, float)):
                self.errors.append(f"Expected number for field: {path}")
        elif type_name == "string":
            if not isinstance(value, str):
                self.errors.append(f"Expected string for field: {path}")
        elif type_name == "bytes":
            if not isinstance(value, (str, bytes)):
                self.errors.append(f"Expected bytes/string for field: {path}")


class ProtoDiffer:
    def __init__(self, proto_file: ProtoFile):
        self.proto_file = proto_file

    def diff(self, message_name: str, data1: dict, data2: dict) -> List[dict]:
        msg_def = self._resolve_message(message_name)
        diffs = []
        all_keys = set(list(data1.keys()) + list(data2.keys()))
        for key in sorted(all_keys):
            v1 = data1.get(key)
            v2 = data2.get(key)
            fd = msg_def.fields_by_name.get(key) if msg_def else None
            if v1 is None and v2 is not None:
                diffs.append({"field": key, "change": "added", "new_value": v2})
            elif v1 is not None and v2 is None:
                diffs.append({"field": key, "change": "removed", "old_value": v1})
            elif v1 != v2:
                if isinstance(v1, dict) and isinstance(v2, dict):
                    nested_diffs = self._diff_nested(fd, v1, v2)
                    if nested_diffs:
                        diffs.append({"field": key, "change": "modified", "details": nested_diffs})
                elif isinstance(v1, list) and isinstance(v2, list):
                    diffs.append({"field": key, "change": "modified",
                                  "old_value": v1, "new_value": v2})
                else:
                    diffs.append({"field": key, "change": "modified",
                                  "old_value": v1, "new_value": v2})
        return diffs

    def _diff_nested(self, fd: Optional[FieldDef], d1: dict, d2: dict) -> List[dict]:
        diffs = []
        all_keys = set(list(d1.keys()) + list(d2.keys()))
        for key in sorted(all_keys):
            v1 = d1.get(key)
            v2 = d2.get(key)
            if v1 is None and v2 is not None:
                diffs.append({"field": key, "change": "added", "new_value": v2})
            elif v1 is not None and v2 is None:
                diffs.append({"field": key, "change": "removed", "old_value": v1})
            elif v1 != v2:
                if isinstance(v1, dict) and isinstance(v2, dict):
                    nested = self._diff_nested(None, v1, v2)
                    if nested:
                        diffs.append({"field": key, "change": "modified", "details": nested})
                else:
                    diffs.append({"field": key, "change": "modified", "old_value": v1, "new_value": v2})
        return diffs

    def _resolve_message(self, name: str) -> Optional[MessageDef]:
        if name in self.proto_file.messages:
            return self.proto_file.messages[name]
        for msg in self.proto_file.messages.values():
            found = self._find_nested_message(msg, name)
            if found:
                return found
        return None

    def _find_nested_message(self, msg: MessageDef, name: str) -> Optional[MessageDef]:
        if name in msg.nested_messages:
            return msg.nested_messages[name]
        for nested in msg.nested_messages.values():
            found = self._find_nested_message(nested, name)
            if found:
                return found
        return None


class CodeGenerator:
    def __init__(self, proto_file: ProtoFile):
        self.proto_file = proto_file

    def generate(self) -> str:
        lines = [
            "import struct",
            "import base64",
            "from dataclasses import dataclass, field as dc_field",
            "from typing import Optional, List, Dict, Any, AsyncIterator, Iterator",
            "from abc import ABC, abstractmethod",
            "",
            "",
        ]
        for enum_def in self.proto_file.enums.values():
            lines.extend(self._generate_enum(enum_def))
            lines.append("")
        for msg_def in self.proto_file.messages.values():
            lines.extend(self._generate_message(msg_def))
            lines.append("")
        for svc_def in self.proto_file.services.values():
            lines.extend(self._generate_service_abc(svc_def))
            lines.append("")
        return "\n".join(lines)

    def _generate_service_abc(self, svc_def: ServiceDef) -> List[str]:
        lines = [
            f"class {svc_def.name}(ABC):",
        ]
        for method_name, method_def in svc_def.methods.items():
            req_type = method_def.request_type
            resp_type = method_def.response_type
            if method_def.client_streaming and method_def.server_streaming:
                req_anno = f"Iterator[{req_type}]"
                resp_anno = f"Iterator[{resp_type}]"
            elif method_def.client_streaming:
                req_anno = f"Iterator[{req_type}]"
                resp_anno = resp_type
            elif method_def.server_streaming:
                req_anno = req_type
                resp_anno = f"Iterator[{resp_type}]"
            else:
                req_anno = req_type
                resp_anno = resp_type
            lines.append("")
            lines.append("    @abstractmethod")
            lines.append(f"    def {method_name}(self, request: {req_anno}) -> {resp_anno}:")
            lines.append("        ...")
            lines.append("")
        return lines

    def _generate_enum(self, enum_def: EnumDef) -> List[str]:
        lines = [f"class {enum_def.name}:"]
        for name, number in enum_def.values.items():
            lines.append(f"    {name} = {number}")
        lines.append("")
        lines.append(f"    _value_to_name = {{{', '.join(f'{n}: \'{name}\'' for name, n in enum_def.values.items())}}}")
        lines.append(f"    _name_to_value = {{{', '.join(f'\'{name}\': {n}' for name, n in enum_def.values.items())}}}")
        return lines

    def _generate_message(self, msg_def: MessageDef, indent: str = "") -> List[str]:
        lines = []
        lines.append(f"{indent}@dataclass")
        lines.append(f"{indent}class {msg_def.name}:")
        for field_num in sorted(msg_def.fields.keys()):
            fd = msg_def.fields[field_num]
            py_type = self._proto_type_to_python(fd)
            default = "None"
            if fd.modifier == 'repeated':
                default = "dc_field(default_factory=list)"
            elif fd.default_value is not None:
                if isinstance(fd.default_value, bool):
                    default = f"{'True' if fd.default_value else 'False'}"
                elif isinstance(fd.default_value, str):
                    default = f'"{fd.default_value}"'
                elif isinstance(fd.default_value, int):
                    default = str(fd.default_value)
                elif isinstance(fd.default_value, float):
                    default = str(fd.default_value)
            if fd.modifier == 'repeated':
                lines.append(f"{indent}    {fd.name}: List[{py_type}] = {default}")
            elif fd.modifier == 'optional' or fd.default_value is not None:
                lines.append(f"{indent}    {fd.name}: Optional[{py_type}] = {default}")
            else:
                lines.append(f"{indent}    {fd.name}: {py_type} = {default}")

        for nested_enum in msg_def.nested_enums.values():
            lines.append("")
            lines.extend(self._generate_enum(nested_enum))
        for nested_msg in msg_def.nested_messages.values():
            lines.append("")
            lines.extend(self._generate_message(nested_msg, indent + "    "))

        lines.append("")
        lines.extend(self._generate_encode_method(msg_def, indent))
        lines.append("")
        lines.extend(self._generate_decode_method(msg_def, indent))
        return lines

    def _proto_type_to_python(self, fd: FieldDef) -> str:
        type_name = fd.type_name
        if type_name in ("int32", "int64", "uint32", "uint64", "sint32", "sint64",
                         "fixed32", "sfixed32", "fixed64", "sfixed64"):
            return "int"
        elif type_name == "bool":
            return "bool"
        elif type_name in ("float", "double"):
            return "float"
        elif type_name == "string":
            return "str"
        elif type_name == "bytes":
            return "bytes"
        else:
            return type_name

    def _generate_encode_method(self, msg_def: MessageDef, indent: str) -> List[str]:
        lines = [
            f"{indent}    def encode(self) -> bytes:",
            f"{indent}        result = bytearray()",
        ]
        for field_num in sorted(msg_def.fields.keys()):
            fd = msg_def.fields[field_num]
            wire_type = self._get_wire_type_for_field(fd)
            is_enum = self._resolve_enum(fd.type_name) is not None
            is_message = self._resolve_message(fd.type_name) is not None
            tag_expr = f"({fd.number} << 3) | {wire_type}"
            if fd.modifier == 'repeated':
                if fd.packed:
                    lines.append(f"{indent}        if self.{fd.name}:")
                    lines.append(f"{indent}            packed = bytearray()")
                    lines.append(f"{indent}            for item in self.{fd.name}:")
                    if is_enum:
                        lines.append(f"{indent}                packed.extend(self._encode_varint(self._enum_to_int_{fd.type_name}(item)))")
                    else:
                        lines.append(f"{indent}                packed.extend(self._encode_{fd.type_name}(item))")
                    lines.append(f"{indent}            result.extend(self._encode_varint({tag_expr}))")
                    lines.append(f"{indent}            result.extend(self._encode_varint(len(packed)))")
                    lines.append(f"{indent}            result.extend(packed)")
                else:
                    lines.append(f"{indent}        for item in self.{fd.name}:")
                    lines.append(f"{indent}            result.extend(self._encode_varint({tag_expr}))")
                    if is_message:
                        lines.append(f"{indent}            encoded = item.encode()")
                        lines.append(f"{indent}            result.extend(self._encode_varint(len(encoded)))")
                        lines.append(f"{indent}            result.extend(encoded)")
                    elif is_enum:
                        lines.append(f"{indent}            result.extend(self._encode_varint(self._enum_to_int_{fd.type_name}(item)))")
                    else:
                        lines.append(f"{indent}            result.extend(self._encode_{fd.type_name}(item))")
            else:
                lines.append(f"{indent}        if self.{fd.name} is not None:")
                if is_message:
                    lines.append(f"{indent}            result.extend(self._encode_varint({tag_expr}))")
                    lines.append(f"{indent}            encoded = self.{fd.name}.encode()")
                    lines.append(f"{indent}            result.extend(self._encode_varint(len(encoded)))")
                    lines.append(f"{indent}            result.extend(encoded)")
                elif is_enum:
                    lines.append(f"{indent}            result.extend(self._encode_varint({tag_expr}))")
                    lines.append(f"{indent}            result.extend(self._encode_varint(self._enum_to_int_{fd.type_name}(self.{fd.name})))")
                else:
                    lines.append(f"{indent}            result.extend(self._encode_varint({tag_expr}))")
                    lines.append(f"{indent}            result.extend(self._encode_{fd.type_name}(self.{fd.name}))")
        lines.append(f"{indent}        return bytes(result)")
        return lines

    def _generate_decode_method(self, msg_def: MessageDef, indent: str) -> List[str]:
        lines = [
            f"{indent}    @classmethod",
            f"{indent}    def decode(cls, data: bytes) -> '{msg_def.name}':",
            f"{indent}        obj = cls()",
            f"{indent}        pos = 0",
            f"{indent}        while pos < len(data):",
            f"{indent}            tag, pos = cls._read_varint(data, pos)",
            f"{indent}            field_number = tag >> 3",
            f"{indent}            wire_type = tag & 0x07",
        ]
        first = True
        for field_num in sorted(msg_def.fields.keys()):
            fd = msg_def.fields[field_num]
            wire_type = self._get_wire_type_for_field(fd)
            is_enum = self._resolve_enum(fd.type_name) is not None
            is_message = self._resolve_message(fd.type_name) is not None
            keyword = "if" if first else "elif"
            first = False
            lines.append(f"{indent}            {keyword} field_number == {fd.number}:")
            if fd.modifier == 'repeated' and fd.packed:
                lines.append(f"{indent}                length, pos = cls._read_varint(data, pos)")
                lines.append(f"{indent}                end = pos + length")
                lines.append(f"{indent}                while pos < end:")
                if is_enum:
                    lines.append(f"{indent}                    raw, pos = cls._read_varint(data, pos)")
                    lines.append(f"{indent}                    obj.{fd.name}.append(cls._int_to_enum_{fd.type_name}(raw))")
                else:
                    lines.append(f"{indent}                    val, pos = cls._read_{fd.type_name}(data, pos)")
                    lines.append(f"{indent}                    obj.{fd.name}.append(val)")
            elif fd.modifier == 'repeated':
                if is_message:
                    lines.append(f"{indent}                length, pos = cls._read_varint(data, pos)")
                    lines.append(f"{indent}                sub_data = data[pos:pos+length]")
                    lines.append(f"{indent}                obj.{fd.name}.append({fd.type_name}.decode(sub_data))")
                    lines.append(f"{indent}                pos += length")
                elif is_enum:
                    lines.append(f"{indent}                raw, pos = cls._read_varint(data, pos)")
                    lines.append(f"{indent}                obj.{fd.name}.append(cls._int_to_enum_{fd.type_name}(raw))")
                elif fd.type_name == "string":
                    lines.append(f"{indent}                val, pos = cls._read_string(data, pos)")
                    lines.append(f"{indent}                obj.{fd.name}.append(val)")
                else:
                    lines.append(f"{indent}                val, pos = cls._read_{fd.type_name}(data, pos)")
                    lines.append(f"{indent}                obj.{fd.name}.append(val)")
            else:
                if is_message:
                    lines.append(f"{indent}                length, pos = cls._read_varint(data, pos)")
                    lines.append(f"{indent}                sub_data = data[pos:pos+length]")
                    lines.append(f"{indent}                obj.{fd.name} = {fd.type_name}.decode(sub_data)")
                    lines.append(f"{indent}                pos += length")
                elif is_enum:
                    lines.append(f"{indent}                raw, pos = cls._read_varint(data, pos)")
                    lines.append(f"{indent}                obj.{fd.name} = cls._int_to_enum_{fd.type_name}(raw)")
                elif fd.type_name == "string":
                    lines.append(f"{indent}                val, pos = cls._read_string(data, pos)")
                    lines.append(f"{indent}                obj.{fd.name} = val")
                elif fd.type_name == "bytes":
                    lines.append(f"{indent}                val, pos = cls._read_bytes(data, pos)")
                    lines.append(f"{indent}                obj.{fd.name} = val")
                else:
                    lines.append(f"{indent}                val, pos = cls._read_{fd.type_name}(data, pos)")
                    lines.append(f"{indent}                obj.{fd.name} = val")
        lines.append(f"{indent}            elif wire_type == 0:")
        lines.append(f"{indent}                _, pos = cls._read_varint(data, pos)")
        lines.append(f"{indent}            elif wire_type == 1:")
        lines.append(f"{indent}                pos += 8")
        lines.append(f"{indent}            elif wire_type == 2:")
        lines.append(f"{indent}                length, pos = cls._read_varint(data, pos)")
        lines.append(f"{indent}                pos += length")
        lines.append(f"{indent}            elif wire_type == 5:")
        lines.append(f"{indent}                pos += 4")
        lines.append(f"{indent}        return obj")
        lines.append("")
        lines.extend(self._generate_enum_helpers(msg_def, indent))
        lines.extend(self._generate_helper_methods(msg_def, indent))
        return lines

    def _generate_enum_helpers(self, msg_def: MessageDef, indent: str) -> List[str]:
        lines = []
        enum_types_used = set()
        for fd in msg_def.fields.values():
            enum_def = self._resolve_enum(fd.type_name)
            if enum_def:
                enum_types_used.add(fd.type_name)
        for enum_name in sorted(enum_types_used):
            enum_def = self._resolve_enum(enum_name)
            name_to_val = ', '.join(f"'{n}': {v}" for n, v in enum_def.values.items())
            val_to_name = ', '.join(f"{v}: '{n}'" for n, v in enum_def.values.items())
            lines.append(f"{indent}    _enum_{enum_name}_name_to_val = {{{name_to_val}}}")
            lines.append(f"{indent}    _enum_{enum_name}_val_to_name = {{{val_to_name}}}")
            lines.append("")
            lines.append(f"{indent}    @staticmethod")
            lines.append(f"{indent}    def _enum_to_int_{enum_name}(value):")
            lines.append(f"{indent}        if isinstance(value, str):")
            lines.append(f"{indent}            return {msg_def.name}._enum_{enum_name}_name_to_val.get(value, 0)")
            lines.append(f"{indent}        return int(value)")
            lines.append("")
            lines.append(f"{indent}    @staticmethod")
            lines.append(f"{indent}    def _int_to_enum_{enum_name}(value):")
            lines.append(f"{indent}        return {msg_def.name}._enum_{enum_name}_val_to_name.get(value, value)")
            lines.append("")
        return lines

    def _generate_helper_methods(self, msg_def: MessageDef, indent: str) -> List[str]:
        lines = [
            f"{indent}    @staticmethod",
            f"{indent}    def _encode_varint(value: int) -> bytes:",
            f"{indent}        if value < 0:",
            f"{indent}            value = value & 0xFFFFFFFFFFFFFFFF",
            f"{indent}        result = bytearray()",
            f"{indent}        while value > 0x7F:",
            f"{indent}            result.append((value & 0x7F) | 0x80)",
            f"{indent}            value >>= 7",
            f"{indent}        result.append(value & 0x7F)",
            f"{indent}        return bytes(result)",
            "",
            f"{indent}    @staticmethod",
            f"{indent}    def _read_varint(data: bytes, pos: int):",
            f"{indent}        result = 0",
            f"{indent}        shift = 0",
            f"{indent}        while pos < len(data):",
            f"{indent}            b = data[pos]",
            f"{indent}            pos += 1",
            f"{indent}            result |= (b & 0x7F) << shift",
            f"{indent}            if (b & 0x80) == 0:",
            f"{indent}                return result, pos",
            f"{indent}            shift += 7",
            f"{indent}        return result, pos",
        ]
        type_methods = set()
        for fd in msg_def.fields.values():
            type_methods.add(fd.type_name)
        for type_name in sorted(type_methods):
            if type_name == "int32":
                lines.extend([
                    f"{indent}    @staticmethod",
                    f"{indent}    def _encode_int32(value: int) -> bytes:",
                    f"{indent}        return {msg_def.name}._encode_varint(value & 0xFFFFFFFFFFFFFFFF)",
                    "",
                    f"{indent}    @staticmethod",
                    f"{indent}    def _read_int32(data: bytes, pos: int):",
                    f"{indent}        v, pos = {msg_def.name}._read_varint(data, pos)",
                    f"{indent}        if v >= 0x80000000: v -= 0x100000000",
                    f"{indent}        return v, pos",
                ])
            elif type_name == "int64":
                lines.extend([
                    f"{indent}    @staticmethod",
                    f"{indent}    def _encode_int64(value: int) -> bytes:",
                    f"{indent}        return {msg_def.name}._encode_varint(value & 0xFFFFFFFFFFFFFFFF)",
                    "",
                    f"{indent}    @staticmethod",
                    f"{indent}    def _read_int64(data: bytes, pos: int):",
                    f"{indent}        v, pos = {msg_def.name}._read_varint(data, pos)",
                    f"{indent}        if v >= 0x8000000000000000: v -= 0x10000000000000000",
                    f"{indent}        return v, pos",
                ])
            elif type_name in ("uint32", "uint64"):
                lines.extend([
                    f"{indent}    @staticmethod",
                    f"{indent}    def _encode_{type_name}(value: int) -> bytes:",
                    f"{indent}        return {msg_def.name}._encode_varint(value)",
                    "",
                    f"{indent}    @staticmethod",
                    f"{indent}    def _read_{type_name}(data: bytes, pos: int):",
                    f"{indent}        return {msg_def.name}._read_varint(data, pos)",
                ])
            elif type_name == "bool":
                lines.extend([
                    f"{indent}    @staticmethod",
                    f"{indent}    def _encode_bool(value: bool) -> bytes:",
                    f"{indent}        return {msg_def.name}._encode_varint(1 if value else 0)",
                    "",
                    f"{indent}    @staticmethod",
                    f"{indent}    def _read_bool(data: bytes, pos: int):",
                    f"{indent}        v, pos = {msg_def.name}._read_varint(data, pos)",
                    f"{indent}        return bool(v), pos",
                ])
            elif type_name == "float":
                lines.extend([
                    f"{indent}    @staticmethod",
                    f"{indent}    def _encode_float(value: float) -> bytes:",
                    f"{indent}        return struct.pack('<f', value)",
                    "",
                    f"{indent}    @staticmethod",
                    f"{indent}    def _read_float(data: bytes, pos: int):",
                    f"{indent}        return struct.unpack('<f', data[pos:pos+4])[0], pos+4",
                ])
            elif type_name == "double":
                lines.extend([
                    f"{indent}    @staticmethod",
                    f"{indent}    def _encode_double(value: float) -> bytes:",
                    f"{indent}        return struct.pack('<d', value)",
                    "",
                    f"{indent}    @staticmethod",
                    f"{indent}    def _read_double(data: bytes, pos: int):",
                    f"{indent}        return struct.unpack('<d', data[pos:pos+8])[0], pos+8",
                ])
            elif type_name in ("fixed32", "sfixed32"):
                fmt = "I" if type_name == "fixed32" else "i"
                lines.extend([
                    f"{indent}    @staticmethod",
                    f"{indent}    def _encode_{type_name}(value: int) -> bytes:",
                    f"{indent}        return struct.pack('<{fmt}', value)",
                    "",
                    f"{indent}    @staticmethod",
                    f"{indent}    def _read_{type_name}(data: bytes, pos: int):",
                    f"{indent}        return struct.unpack('<{fmt}', data[pos:pos+4])[0], pos+4",
                ])
            elif type_name in ("fixed64", "sfixed64"):
                fmt = "Q" if type_name == "fixed64" else "q"
                lines.extend([
                    f"{indent}    @staticmethod",
                    f"{indent}    def _encode_{type_name}(value: int) -> bytes:",
                    f"{indent}        return struct.pack('<{fmt}', value)",
                    "",
                    f"{indent}    @staticmethod",
                    f"{indent}    def _read_{type_name}(data: bytes, pos: int):",
                    f"{indent}        return struct.unpack('<{fmt}', data[pos:pos+8])[0], pos+8",
                ])
            elif type_name == "string":
                lines.extend([
                    f"{indent}    @staticmethod",
                    f"{indent}    def _encode_string(value: str) -> bytes:",
                    f"{indent}        encoded = value.encode('utf-8')",
                    f"{indent}        return {msg_def.name}._encode_varint(len(encoded)) + encoded",
                    "",
                    f"{indent}    @staticmethod",
                    f"{indent}    def _read_string(data: bytes, pos: int):",
                    f"{indent}        length, pos = {msg_def.name}._read_varint(data, pos)",
                    f"{indent}        return data[pos:pos+length].decode('utf-8'), pos+length",
                ])
            elif type_name == "bytes":
                lines.extend([
                    f"{indent}    @staticmethod",
                    f"{indent}    def _encode_bytes(value: bytes) -> bytes:",
                    f"{indent}        if isinstance(value, str): value = base64.b64decode(value)",
                    f"{indent}        return {msg_def.name}._encode_varint(len(value)) + value",
                    "",
                    f"{indent}    @staticmethod",
                    f"{indent}    def _read_bytes(data: bytes, pos: int):",
                    f"{indent}        length, pos = {msg_def.name}._read_varint(data, pos)",
                    f"{indent}        return data[pos:pos+length], pos+length",
                ])
        return lines

    def _get_wire_type_for_field(self, fd: FieldDef) -> int:
        if fd.type_name in TYPE_MAP:
            return TYPE_MAP[fd.type_name]
        if self._resolve_enum(fd.type_name):
            return WIRE_VARINT
        if self._resolve_message(fd.type_name):
            return WIRE_LENGTH_DELIMITED
        return WIRE_VARINT

    def _resolve_enum(self, name: str) -> Optional[EnumDef]:
        if name in self.proto_file.enums:
            return self.proto_file.enums[name]
        for msg in self.proto_file.messages.values():
            found = self._find_nested_enum(msg, name)
            if found:
                return found
        return None

    def _find_nested_enum(self, msg: MessageDef, name: str) -> Optional[EnumDef]:
        if name in msg.nested_enums:
            return msg.nested_enums[name]
        for nested in msg.nested_messages.values():
            found = self._find_nested_enum(nested, name)
            if found:
                return found
        return None

    def _resolve_message(self, name: str) -> Optional[MessageDef]:
        if name in self.proto_file.messages:
            return self.proto_file.messages[name]
        for msg in self.proto_file.messages.values():
            found = self._find_nested_message(msg, name)
            if found:
                return found
        return None

    def _find_nested_message(self, msg: MessageDef, name: str) -> Optional[MessageDef]:
        if name in msg.nested_messages:
            return msg.nested_messages[name]
        for nested in msg.nested_messages.values():
            found = self._find_nested_message(nested, name)
            if found:
                return found
        return None


def find_message_name(proto_file: ProtoFile, proto_path: str) -> Optional[str]:
    if proto_file.messages:
        last_key = list(proto_file.messages.keys())[-1]
        return last_key
    return None


def cmd_encode(args):
    proto_file = ProtoParser().parse_file(args.proto)
    msg_name = args.message or find_message_name(proto_file, args.proto)
    if not msg_name:
        print("Error: No message found in proto file", file=sys.stderr)
        sys.exit(1)
    with open(args.data, 'r') as f:
        data = json.load(f)
    encoder = ProtoEncoder(proto_file)
    encoded = encoder.encode(msg_name, data)
    if args.output:
        with open(args.output, 'wb') as f:
            f.write(encoded)
        print(f"Encoded {len(encoded)} bytes to {args.output}")
    else:
        sys.stdout.buffer.write(encoded)


def cmd_decode(args):
    proto_file = ProtoParser().parse_file(args.proto)
    msg_name = args.message or find_message_name(proto_file, args.proto)
    if not msg_name:
        print("Error: No message found in proto file", file=sys.stderr)
        sys.exit(1)

    msg_def = None
    for mn, md in proto_file.messages.items():
        if mn == msg_name:
            msg_def = md
            break

    decoder = ProtoDecoder(proto_file)
    formatter = TreeFormatter()

    if args.framed:
        with open(args.input, 'rb') as f:
            data = f.read()

        pos = 0
        count = 0
        all_decoded = []
        while pos + 4 <= len(data):
            length = struct.unpack('>I', data[pos:pos+4])[0]
            pos += 4
            if pos + length > len(data):
                break
            msg_data = data[pos:pos+length]
            pos += length

            decoded = decoder.decode(msg_name, msg_data)
            all_decoded.append(decoded)

            count += 1
            print(f"{BOLD}Message #{count} ({length} bytes){RESET}")
            print(f"{msg_name} {{")
            print(formatter.format_message(msg_def, decoded, indent=1))
            print("}")
            print()

        print(f"Total: {count} message(s) decoded from framed format")

        if args.json_output:
            json_data = json.dumps(all_decoded, indent=2, ensure_ascii=False, default=str)
            if args.output:
                with open(args.output, 'w') as f:
                    f.write(json_data)
                print(f"\nJSON output written to {args.output}")
            else:
                print("\n--- JSON ---")
                print(json_data)
    else:
        with open(args.input, 'rb') as f:
            data = f.read()
        decoded = decoder.decode(msg_name, data)
        print(f"{BOLD}{msg_name}{RESET} {{")
        print(formatter.format_message(msg_def, decoded, indent=1))
        print("}")
        if args.json_output:
            json_data = json.dumps(decoded, indent=2, ensure_ascii=False, default=str)
            if args.output:
                with open(args.output, 'w') as f:
                    f.write(json_data)
                print(f"JSON output written to {args.output}")
            else:
                print("\n--- JSON ---")
                print(json_data)


def cmd_raw(args):
    with open(args.input, 'rb') as f:
        data = f.read()
    proto_file = ProtoFile(filename="")
    decoder = ProtoDecoder(proto_file)
    raw_fields = decoder.decode_raw(data)
    formatter = TreeFormatter()
    print(f"{BOLD}Raw decode ({len(data)} bytes){RESET}")
    print(formatter.format_raw(raw_fields))


def cmd_diff(args):
    proto_file = ProtoParser().parse_file(args.proto)
    msg_name = args.message or find_message_name(proto_file, args.proto)
    with open(args.data1, 'r') as f:
        data1 = json.load(f)
    with open(args.data2, 'r') as f:
        data2 = json.load(f)
    differ = ProtoDiffer(proto_file)
    diffs = differ.diff(msg_name, data1, data2)
    if not diffs:
        print(f"{GREEN}No differences found.{RESET}")
        return
    print(f"{BOLD}Differences:{RESET}")
    for d in diffs:
        change = d["change"]
        field = d["field"]
        if change == "added":
            print(f"  {GREEN}+{field}{RESET}: {d['new_value']}")
        elif change == "removed":
            print(f"  {RED}-{field}{RESET}: {d['old_value']}")
        elif change == "modified":
            if "details" in d:
                print(f"  {YELLOW}~{field}{RESET}:")
                for detail in d["details"]:
                    sub_change = detail["change"]
                    sub_field = detail["field"]
                    if sub_change == "added":
                        print(f"    {GREEN}+{sub_field}{RESET}: {detail['new_value']}")
                    elif sub_change == "removed":
                        print(f"    {RED}-{sub_field}{RESET}: {detail['old_value']}")
                    elif sub_change == "modified":
                        print(f"    {YELLOW}~{sub_field}{RESET}: {detail.get('old_value', '')} -> {detail.get('new_value', '')}")
            else:
                print(f"  {YELLOW}~{field}{RESET}: {d.get('old_value', '')} -> {d.get('new_value', '')}")


def cmd_validate(args):
    proto_file = ProtoParser().parse_file(args.proto)
    msg_name = args.message or find_message_name(proto_file, args.proto)
    with open(args.data, 'r') as f:
        data = json.load(f)
    validator = ProtoValidator(proto_file)
    errors = validator.validate(msg_name, data)
    if not errors:
        print(f"{GREEN}Validation passed.{RESET}")
    else:
        print(f"{RED}Validation failed:{RESET}")
        for err in errors:
            print(f"  {RED}✗{RESET} {err}")
        sys.exit(1)


def cmd_service(args):
    proto_file = ProtoParser().parse_file(args.proto)
    if not proto_file.services:
        print("No services found in proto file")
        return
    for svc_name, svc_def in proto_file.services.items():
        print(f"{BOLD}service {svc_name}{RESET} {{")
        for method_name, method_def in svc_def.methods.items():
            req_stream = "stream " if method_def.client_streaming else ""
            resp_stream = "stream " if method_def.server_streaming else ""
            sig = f"  rpc {method_name}({req_stream}{method_def.request_type}) returns ({resp_stream}{method_def.response_type});"
            print(sig)
        print("}")


def cmd_compat(args):
    parser = ProtoParser()
    proto1 = parser.parse_file(args.proto1)
    proto2 = parser.parse_file(args.proto2)

    msg_name1 = args.message or find_message_name(proto1, args.proto1)
    msg_name2 = args.message or find_message_name(proto2, args.proto2)
    msg_name = msg_name1 or msg_name2

    if not msg_name:
        print("Error: No message found in proto files", file=sys.stderr)
        sys.exit(1)

    msg1 = proto1.messages.get(msg_name)
    msg2 = proto2.messages.get(msg_name)

    if msg1 is None:
        print(f"Error: Message '{msg_name}' not found in {args.proto1}", file=sys.stderr)
        sys.exit(1)
    if msg2 is None:
        print(f"Error: Message '{msg_name}' not found in {args.proto2}", file=sys.stderr)
        sys.exit(1)

    print(f"{BOLD}Compatibility Analysis: {msg_name}{RESET}")
    print(f"  Old: {args.proto1}")
    print(f"  New: {args.proto2}")
    print()

    changes = []

    all_field_nums = set(msg1.fields.keys()) | set(msg2.fields.keys())

    for field_num in sorted(all_field_nums):
        fd1 = msg1.fields.get(field_num)
        fd2 = msg2.fields.get(field_num)

        if fd1 is not None and fd2 is not None:
            if fd1.type_name != fd2.type_name:
                changes.append({
                    'field': f"{fd1.name} (field {field_num})",
                    'change': 'type_changed',
                    'old_type': fd1.type_name,
                    'new_type': fd2.type_name,
                    'level': 'breaking',
                    'impact': 'Changing field type breaks both forward and backward compatibility. Old readers cannot parse new data, and new readers cannot parse old data.',
                })
            elif fd1.name != fd2.name:
                changes.append({
                    'field': f"{fd1.name} → {fd2.name} (field {field_num})",
                    'change': 'renamed',
                    'level': 'safe',
                    'impact': 'Field renaming is wire-format compatible. The field number remains the same, so serialization is unaffected.',
                })
            elif fd1.modifier != fd2.modifier:
                if fd1.modifier == 'required' and fd2.modifier != 'required':
                    changes.append({
                        'field': f"{fd1.name} (field {field_num})",
                        'change': 'required_removed',
                        'old_modifier': fd1.modifier,
                        'new_modifier': fd2.modifier,
                        'level': 'warning',
                        'impact': 'Removing required modifier is backward compatible (new readers accept old data) but may break forward compatibility if old readers expect this field.',
                    })
                elif fd1.modifier != 'required' and fd2.modifier == 'required':
                    changes.append({
                        'field': f"{fd1.name} (field {field_num})",
                        'change': 'required_added',
                        'old_modifier': fd1.modifier,
                        'new_modifier': fd2.modifier,
                        'level': 'breaking',
                        'impact': 'Adding required modifier breaks backward compatibility. Old data without this field will be rejected by new readers.',
                    })

        elif fd1 is not None and fd2 is None:
            if fd1.modifier == 'required':
                changes.append({
                    'field': f"{fd1.name} (field {field_num})",
                    'change': 'required_removed',
                    'level': 'breaking',
                    'impact': 'Deleting a required field is a breaking change. Old readers will fail when parsing messages from new senders that omit this field.',
                })
            else:
                changes.append({
                    'field': f"{fd1.name} (field {field_num})",
                    'change': 'optional_removed',
                    'level': 'warning',
                    'impact': 'Deleting an optional field is generally safe for wire format, but old code may still reference it. Consider reserving the field number.',
                })

        elif fd2 is not None and fd1 is None:
            if fd2.modifier == 'required':
                changes.append({
                    'field': f"{fd2.name} (field {field_num})",
                    'change': 'required_added',
                    'level': 'breaking',
                    'impact': 'Adding a new required field breaks backward compatibility. Old data without this field will be rejected.',
                })
            else:
                changes.append({
                    'field': f"{fd2.name} (field {field_num})",
                    'change': 'optional_added',
                    'level': 'safe',
                    'impact': 'Adding a new optional field is fully compatible. Old readers will ignore it, new readers will use the default value if missing.',
                })

    if not changes:
        print(f"{GREEN}No changes detected. Fully compatible.{RESET}")
        return

    safe_count = sum(1 for c in changes if c['level'] == 'safe')
    warning_count = sum(1 for c in changes if c['level'] == 'warning')
    breaking_count = sum(1 for c in changes if c['level'] == 'breaking')

    print(f"{BOLD}Summary:{RESET}")
    if breaking_count > 0:
        print(f"  {RED}✗ {breaking_count} breaking change(s){RESET}")
    if warning_count > 0:
        print(f"  {YELLOW}⚠ {warning_count} warning(s){RESET}")
    if safe_count > 0:
        print(f"  {GREEN}✓ {safe_count} safe change(s){RESET}")
    print()

    for change in changes:
        if change['level'] == 'safe':
            level_str = f"{GREEN}SAFE{RESET}"
        elif change['level'] == 'warning':
            level_str = f"{YELLOW}WARNING{RESET}"
        else:
            level_str = f"{RED}BREAKING{RESET}"

        print(f"  [{level_str}] {change['field']}")
        print(f"      {DIM}Change: {change['change'].replace('_', ' ')}{RESET}")
        print(f"      {change['impact']}")
        print()

    if breaking_count > 0:
        sys.exit(1)


def cmd_inspect(args):
    with open(args.input, 'rb') as f:
        data = f.read()

    msg_def = None
    if args.proto:
        parser = ProtoParser()
        proto_file = parser.parse_file(args.proto)
        msg_name = args.message or find_message_name(proto_file, args.proto)
        if msg_name:
            msg_def = proto_file.messages.get(msg_name)

    annotations = []
    highlight_ranges = []

    decoder = WireDecoder(data)
    while decoder.has_data():
        start_pos = decoder.pos
        field_number, wire_type = decoder.read_tag()
        tag_end_pos = decoder.pos

        for i in range(start_pos, tag_end_pos):
            byte_val = data[i]
            is_last = (i == tag_end_pos - 1)
            msb_set = (byte_val & 0x80) != 0
            if i == start_pos:
                fn_bits = (field_number << 3) | wire_type
                annotations.append((i, f"tag byte: varint part, field_number={field_number}, wire_type={wire_type} (0x{fn_bits:x}), msb={'1' if msb_set else '0'}"))
            else:
                annotations.append((i, f"tag byte: varint continuation, msb={'1' if msb_set else '0'}"))

        if wire_type == WIRE_VARINT:
            val_start = decoder.pos
            raw_val = decoder.read_varint()
            val_end = decoder.pos
            for i in range(val_start, val_end):
                byte_val = data[i]
                is_last = (i == val_end - 1)
                msb_set = (byte_val & 0x80) != 0
                if i == val_start:
                    annotations.append((i, f"value byte: varint part, value={raw_val}, msb={'1' if msb_set else '0'}"))
                else:
                    annotations.append((i, f"value byte: varint continuation, msb={'1' if msb_set else '0'}"))
            field_end = val_end

        elif wire_type == WIRE_FIXED64:
            val_start = decoder.pos
            decoder.read_fixed64()
            val_end = decoder.pos
            for i in range(val_start, val_end):
                annotations.append((i, f"fixed64 byte {i - val_start + 1}/8"))
            field_end = val_end

        elif wire_type == WIRE_LENGTH_DELIMITED:
            len_start = decoder.pos
            length = decoder.read_varint()
            len_end = decoder.pos
            for i in range(len_start, len_end):
                byte_val = data[i]
                msb_set = (byte_val & 0x80) != 0
                if i == len_start:
                    annotations.append((i, f"length prefix byte: varint part, length={length}, msb={'1' if msb_set else '0'}"))
                else:
                    annotations.append((i, f"length prefix byte: varint continuation, msb={'1' if msb_set else '0'}"))
            data_start = len_end
            data_end = data_start + length
            for i in range(data_start, data_end):
                b = data[i]
                display = chr(b) if 32 <= b < 127 else '.'
                annotations.append((i, f"data byte {i - data_start + 1}/{length}: 0x{b:02x} ('{display}')"))
            decoder.pos = data_end
            field_end = data_end

        elif wire_type == WIRE_FIXED32:
            val_start = decoder.pos
            decoder.read_fixed32()
            val_end = decoder.pos
            for i in range(val_start, val_end):
                annotations.append((i, f"fixed32 byte {i - val_start + 1}/4"))
            field_end = val_end

        else:
            decoder.skip_field(wire_type)
            field_end = decoder.pos

        if args.highlight and field_number == args.highlight:
            highlight_ranges.append((start_pos, field_end))

    annotation_map = {offset: desc for offset, desc in annotations}

    print(f"{BOLD}Binary Analysis: {args.input}{RESET}")
    print(f"  Total: {len(data)} bytes")
    if msg_def:
        print(f"  Schema: {args.proto} ({msg_def.name})")
    if args.highlight:
        print(f"  Highlighting field {args.highlight}")
    print()

    for offset in range(len(data)):
        byte_val = data[offset]
        hex_str = f"{byte_val:02x}"
        is_highlighted = any(start <= offset < end for start, end in highlight_ranges)

        annotation = annotation_map.get(offset, "")

        if is_highlighted:
            prefix = f"{BOLD}{RED}▶{RESET} "
            hex_display = f"{RED}{hex_str}{RESET}"
        else:
            prefix = "  "
            hex_display = f"{CYAN}{hex_str}{RESET}"

        offset_str = f"{offset:08x}"
        print(f"{prefix}{offset_str}  {hex_display}  {annotation}")

    print()
    print(f"{BOLD}Legend:{RESET}")
    print(f"  {YELLOW}Wire types:{RESET} 0=varint, 1=fixed64, 2=length-delimited, 5=fixed32")
    print(f"  {YELLOW}Tag format:{RESET} (field_number << 3) | wire_type")
    print(f"  {YELLOW}Varint:{RESET} MSB=1 indicates more bytes follow, MSB=0 is last byte")
    if args.highlight:
        print(f"  {RED}▶{RESET} = Highlighted bytes for field {args.highlight}")


def cmd_batch(args):
    parser = ProtoParser()
    proto_file = parser.parse_file(args.proto)
    msg_name = args.message or find_message_name(proto_file, args.proto)
    if not msg_name:
        print("Error: No message found in proto file", file=sys.stderr)
        sys.exit(1)

    with open(args.data, 'r') as f:
        data_list = json.load(f)

    if not isinstance(data_list, list):
        print("Error: Input JSON must be an array", file=sys.stderr)
        sys.exit(1)

    encoder = ProtoEncoder(proto_file)
    result = bytearray()
    count = 0

    for data in data_list:
        encoded = encoder.encode(msg_name, data)
        length_prefix = struct.pack('>I', len(encoded))
        result += length_prefix
        result += encoded
        count += 1

    if args.output:
        with open(args.output, 'wb') as f:
            f.write(bytes(result))
        print(f"Batch encoded {count} messages ({len(result)} bytes total) to {args.output}")
    else:
        sys.stdout.buffer.write(bytes(result))


def cmd_stats(args):
    with open(args.input, 'rb') as f:
        data = f.read()

    proto_file = None
    msg_def = None
    if args.proto:
        parser = ProtoParser()
        proto_file = parser.parse_file(args.proto)
        msg_name = args.message or find_message_name(proto_file, args.proto)
        if msg_name:
            msg_def = proto_file.messages.get(msg_name)

    field_stats = {}
    decoder = WireDecoder(data)
    total_size = len(data)

    while decoder.has_data():
        start_pos = decoder.pos
        field_number, wire_type = decoder.read_tag()

        if wire_type == WIRE_VARINT:
            decoder.read_varint()
        elif wire_type == WIRE_FIXED64:
            decoder.read_fixed64()
        elif wire_type == WIRE_LENGTH_DELIMITED:
            decoder.read_length_delimited()
        elif wire_type == WIRE_FIXED32:
            decoder.read_fixed32()
        else:
            decoder.skip_field(wire_type)

        end_pos = decoder.pos
        field_size = end_pos - start_pos

        if field_number not in field_stats:
            field_stats[field_number] = {
                'size': 0,
                'count': 0,
                'wire_type': wire_type,
            }
        field_stats[field_number]['size'] += field_size
        field_stats[field_number]['count'] += 1

    print(f"{BOLD}Space Usage Statistics: {args.input}{RESET}")
    print(f"  Total size: {total_size} bytes")
    print(f"  Fields: {len(field_stats)}")
    print()

    sorted_fields = sorted(field_stats.items(), key=lambda x: x[1]['size'], reverse=True)

    print(f"  {'Field':<12} {'Size':>8} {'Pct':>7} {'Count':>7} {'Type':<20}")
    print(f"  {'─' * 12} {'─' * 8} {'─' * 7} {'─' * 7} {'─' * 20}")

    for field_number, stats in sorted_fields:
        size = stats['size']
        count = stats['count']
        pct = (size / total_size * 100) if total_size > 0 else 0
        wire_name = {0: 'varint', 1: 'fixed64', 2: 'length-delimited', 5: 'fixed32'}.get(wire_type, f'unknown({wire_type})')

        field_label = str(field_number)
        if msg_def and field_number in msg_def.fields:
            fd = msg_def.fields[field_number]
            field_label = f"{field_number} ({fd.name})"

        bar_len = int(pct / 5)
        bar = '█' * bar_len + '░' * (20 - bar_len)

        size_str = f"{size} B"
        if size >= 1024:
            size_str = f"{size/1024:.1f} KB"

        print(f"  {field_label:<12} {size_str:>8} {pct:>6.1f}% {count:>7}  {bar}")

    print()
    print(f"  {DIM}Bar graph represents percentage of total size{RESET}")
    if msg_def:
        print(f"  {DIM}Field names from {args.proto} ({msg_def.name}){RESET}")


def cmd_generate(args):
    proto_file = ProtoParser().parse_file(args.proto)
    generator = CodeGenerator(proto_file)
    code = generator.generate()
    if args.output:
        with open(args.output, 'w') as f:
            f.write(code)
        print(f"Generated code written to {args.output}")
    else:
        print(code)


def main():
    parser = argparse.ArgumentParser(
        description="Protocol Buffers CLI - Pure Python Wire Format",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    p_encode = subparsers.add_parser("encode", help="Encode JSON to protobuf binary")
    p_encode.add_argument("proto", help="Path to .proto file")
    p_encode.add_argument("data", help="Path to JSON data file")
    p_encode.add_argument("-m", "--message", help="Message type name (auto-detected if omitted)")
    p_encode.add_argument("-o", "--output", help="Output binary file path")

    p_decode = subparsers.add_parser("decode", help="Decode protobuf binary to JSON")
    p_decode.add_argument("proto", help="Path to .proto file")
    p_decode.add_argument("input", help="Path to binary protobuf file")
    p_decode.add_argument("-m", "--message", help="Message type name")
    p_decode.add_argument("-o", "--output", help="Output JSON file path")
    p_decode.add_argument("--json-output", action="store_true", help="Also output JSON")

    p_raw = subparsers.add_parser("raw", help="Raw decode without schema")
    p_raw.add_argument("input", help="Path to binary protobuf file")

    p_diff = subparsers.add_parser("diff", help="Diff two protobuf messages")
    p_diff.add_argument("proto", help="Path to .proto file")
    p_diff.add_argument("data1", help="Path to first JSON data file")
    p_diff.add_argument("data2", help="Path to second JSON data file")
    p_diff.add_argument("-m", "--message", help="Message type name")

    p_validate = subparsers.add_parser("validate", help="Validate JSON against schema")
    p_validate.add_argument("proto", help="Path to .proto file")
    p_validate.add_argument("data", help="Path to JSON data file")
    p_validate.add_argument("-m", "--message", help="Message type name")

    p_generate = subparsers.add_parser("generate", help="Generate Python dataclasses")
    p_generate.add_argument("proto", help="Path to .proto file")
    p_generate.add_argument("-o", "--output", help="Output Python file path")

    p_service = subparsers.add_parser("service", help="List service definitions and RPC methods")
    p_service.add_argument("proto", help="Path to .proto file")

    p_compat = subparsers.add_parser("compat", help="Analyze compatibility between two proto file versions")
    p_compat.add_argument("proto1", help="Path to old version .proto file")
    p_compat.add_argument("proto2", help="Path to new version .proto file")
    p_compat.add_argument("-m", "--message", help="Message type name to compare (auto-detect if omitted)")

    p_inspect = subparsers.add_parser("inspect", help="Byte-level analysis of protobuf binary")
    p_inspect.add_argument("input", help="Path to binary protobuf file")
    p_inspect.add_argument("--proto", help="Path to .proto file for semantic analysis")
    p_inspect.add_argument("-m", "--message", help="Message type name")
    p_inspect.add_argument("--highlight", type=int, help="Highlight bytes for this field number")

    p_batch = subparsers.add_parser("batch", help="Batch encode multiple messages from JSON array")
    p_batch.add_argument("proto", help="Path to .proto file")
    p_batch.add_argument("data", help="Path to JSON array file")
    p_batch.add_argument("-m", "--message", help="Message type name (auto-detected if omitted)")
    p_batch.add_argument("-o", "--output", help="Output binary file path")

    p_stats = subparsers.add_parser("stats", help="Analyze space usage distribution of protobuf binary")
    p_stats.add_argument("input", help="Path to binary protobuf file")
    p_stats.add_argument("--proto", help="Path to .proto file")
    p_stats.add_argument("-m", "--message", help="Message type name")

    p_decode = subparsers.choices['decode']
    p_decode.add_argument("--framed", action="store_true", help="Decode length-prefixed framed messages")

    args = parser.parse_args()
    if args.command == "encode":
        cmd_encode(args)
    elif args.command == "decode":
        cmd_decode(args)
    elif args.command == "raw":
        cmd_raw(args)
    elif args.command == "diff":
        cmd_diff(args)
    elif args.command == "validate":
        cmd_validate(args)
    elif args.command == "generate":
        cmd_generate(args)
    elif args.command == "service":
        cmd_service(args)
    elif args.command == "compat":
        cmd_compat(args)
    elif args.command == "inspect":
        cmd_inspect(args)
    elif args.command == "batch":
        cmd_batch(args)
    elif args.command == "stats":
        cmd_stats(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
