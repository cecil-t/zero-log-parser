#!/usr/bin/env python3

"""
Little decoder utility to parse Zero Motorcycle main bike board (MBB) and
battery management system (BMS) logs. These may be extracted from the bike
using the Zero mobile app. Once paired over bluetooth, select 'Support' >
'Email bike logs' and send the logs to yourself rather than / in addition to
zero support.

Usage:

   $ python zero_log_parser.py <*.bin file> [-o output_file]

Architecture:
This parser uses a hybrid approach combining Gen2/Gen3 binary parsing with
structured data extraction. Gen2 parsers have been optimized to generate
structured data directly from binary data, eliminating the "string formatting
→ regex re-parsing" overhead that existed previously.

Gen2 Parser Optimization - Completed (19 methods):
- Phase 1: disarmed_status(), bms_contactor_state(), bms_soc_adj_voltage()
- Phase 2: battery_status(), bms_discharge_cut(), bms_contactor_drive()
- Phase 3: bms_curr_sens_zero(), sevcon_status(), bms_isolation_fault(), power_state()
- Phase 4: charger_status(), bms_reflash(), key_state()
- Phase 5: battery_discharge_current_limited(), low_chassis_isolation(), sevcon_power_state(), battery_contactor_closed()
- Additional: vehicle_state_telemetry(), sensor_data()

All optimized parsers use direct binary extraction via BinaryTools.unpack() and
generate structured JSON data with human-readable conditions for all output formats.
This eliminates the previous "string formatting → regex re-parsing" overhead while
maintaining full backward compatibility. Redundant patterns removed from improve_message_parsing.

"""

import bisect
import codecs
import collections
import copy
import dataclasses
import difflib
import hashlib
import itertools
import json
import logging
import os
import re
import string
import struct
from collections import OrderedDict, namedtuple
from dataclasses import dataclass, field
import calendar
from datetime import datetime, timedelta, timezone
from math import trunc
from time import gmtime, localtime, strftime
from typing import Dict, List, Union, Optional

# Parser version - try to import from package, fallback to hardcoded
try:
    from src.zero_log_parser import __version__ as PARSER_VERSION
except ImportError:
    PARSER_VERSION = "2.2.0"  # Fallback version

# Localized time format - use system locale preference
ZERO_TIME_FORMAT = '%Y-%m-%d %H:%M:%S'  # ISO format is more universal
# The output from the MBB (via serial port) lists time as GMT-7
MBB_TIMESTAMP_GMT_OFFSET = -7 * 60 * 60


class UnreadableLogError(ValueError):
    """Raised when a file cannot be a decodable Zero log at all: too short to
    hold the header its format needs, or holding no log entries to walk.
    The message names the reason and is meant to be shown to the user as is."""


class MergeRefusedError(ValueError):
    """Raised when several files cannot be merged into one log: one cannot be
    read, or they are not downloads of the same board (merge_log_data). The
    message names the reason and is meant to be shown to the user as is."""


class MismatchingVinError(MergeRefusedError):
    """Raised when attempting to merge LogData objects with different VINs"""
    def __init__(self, vin1, vin2):
        self.vin1 = vin1
        self.vin2 = vin2
        super().__init__(f"Cannot merge logs with different VINs: '{vin1}' != '{vin2}'")


class UnescapeError(ValueError):
    """Raised by BinaryTools.unescape_block for a 0xfe 0x00 pair, which has no
    decoded value under the escape rule (0xfe xor (next - 1)). Real logs carry
    this pair only in damaged entries; the valid escape pairs are fe 01 (0xfe)
    and fe 4d (0xb2)."""


try:
    from src.zero_log_parser.utils import get_timezone_offset
except ImportError:
    try:
        from zero_log_parser.utils import get_timezone_offset
    except ImportError:
        pass


@dataclass
class ProcessedLogEntry:
    """Standardized log entry structure for all output formats"""
    entry_number: int
    timestamp: str
    sort_timestamp: float
    log_level: str
    event: str
    conditions: str
    uninterpreted: str = ""
    structured_data: Optional[dict] = None
    has_structured_data: bool = False
    message_type: str = "unknown"
    original_timestamp: Optional[str] = None  # Raw timestamp (the uint32 as read), as text
    raw_timestamp: Optional[int] = None       # The raw uint32 itself
    uptime_s: Optional[int] = None            # Seconds since power-on, when the raw value is one
    time_source: Optional[str] = None         # "clock", "backfilled", "uptime" (None: no raw time)
    time_repair: Optional[str] = None         # "page_marker": clock value rebuilt (Gen2.marker_clock_low_bits)
    frame_repair: Optional[str] = None        # "download_stamp": entry whose 0xb2 the download stamp wiped (Gen2.stamp_wiped_length)
    follows_entry_number: Optional[int] = None  # recovered entry numbered after the last: the entry it follows in the file
    time_note: Optional[str] = None           # why an entry has no usable date (Gen2.label_time_notes)
    # Gen3 text restored from the shipped template table (see Gen2.gen3_text_message)
    text_restored: bool = False
    restored_spans: Optional[list] = None      # [{offset, length, text}], offsets into the restored message
    restoration_kind: Optional[str] = None     # "strict" or "parameterized"
    restoration_reading: Optional[str] = None  # "overwrite" or "inserted"
    template_id: Optional[str] = None
    event_as_read: Optional[str] = None        # the line with its original corrupted span
    event_has_newline: bool = False            # a newline inside the message: shown as " | " in text and tabular output
    # Not in any output: what a merge of several files needs (merge_log_data)
    raw_bytes: Optional[bytes] = field(default=None, repr=False)  # the entry's bytes as stored in the file
    log_index: Optional[int] = None            # position in the file's log order
    order_key: Optional[tuple] = None          # the single-file sort key (anchor time, dated, log index)
    # A merged log only (merge_log_data): where the entry came from
    source_file: Optional[int] = None          # index into log_info.source_files
    source_entry_number: Optional[int] = None  # its entry number in that file
    matched_in: Optional[list] = None          # [[source_file, entry number], ...] of its copies in other files

    def __eq__(self, other):
        """
        Compare ProcessedLogEntry objects based on content, not sequence.

        Compares: original_timestamp (or timestamp), event, message_type,
        and structured_data if available, otherwise conditions.
        Excludes: entry_number, log_level, sort_timestamp, uninterpreted, has_structured_data
        """
        if not isinstance(other, ProcessedLogEntry):
            return False

        # Use original_timestamp if available, fallback to timestamp
        self_ts = self.original_timestamp or self.timestamp
        other_ts = other.original_timestamp or other.timestamp

        # Use structured_data if available, otherwise use conditions
        self_content = self.structured_data if self.structured_data else self.conditions
        other_content = other.structured_data if other.structured_data else other.conditions

        return (
            self_ts == other_ts and
            self.event == other.event and
            self.message_type == other.message_type and
            self_content == other_content
        )

    def __hash__(self):
        """
        Generate hash based on content for set operations and deduplication.

        Uses same fields as __eq__: original_timestamp (or timestamp), event,
        message_type, and structured_data or conditions.
        """
        # Use original_timestamp if available, fallback to timestamp
        timestamp_val = self.original_timestamp or self.timestamp

        # Handle structured_data vs conditions with robust hashing for complex data
        if self.structured_data:
            # Convert to JSON string for consistent hashing of complex data structures
            import json
            content_val = json.dumps(self.structured_data, sort_keys=True, separators=(',', ':'))
        else:
            content_val = self.conditions

        return hash((
            timestamp_val,
            self.event,
            self.message_type,
            content_val
        ))


def improve_message_parsing(event_text: str, conditions_text: str = None, verbosity_level: int = 1, logger=None) -> tuple:
    """
    Improve message parsing by removing redundant prefixes and converting structured data to JSON.

    Args:
        event_text: The event text to process
        conditions_text: Optional conditions text
        verbosity_level: Verbosity level (0=quiet, 1=normal, 2=verbose, 3+=very verbose)
        logger: Logger instance for verbose output

    Returns tuple: (improved_event, improved_conditions, json_data, has_json_data, was_modified, modification_type)

    Note: This method tracks modifications to help identify which Gen2 binary parsers
    need to incorporate advanced message parsing directly for optimization.
    """
    if not event_text:
        return event_text, conditions_text, None, False, False, None

    improved_event = event_text
    improved_conditions = conditions_text
    json_data = None
    was_modified = False
    modification_type = None

    # Remove redundant DEBUG: prefix since we have log_level
    original_event = improved_event
    if improved_event.startswith('DEBUG: '):
        improved_event = improved_event[7:]
        was_modified = True
        modification_type = "prefix_removal"
    elif improved_event.startswith('INFO: '):
        improved_event = improved_event[6:]
        was_modified = True
        modification_type = "prefix_removal"
    elif improved_event.startswith('ERROR: '):
        improved_event = improved_event[7:]
        was_modified = True
        modification_type = "prefix_removal"
    elif improved_event.startswith('WARNING: '):
        improved_event = improved_event[9:]
        was_modified = True
        modification_type = "prefix_removal"

    # Handle edge cases only - most patterns have been moved to optimized Gen2 parsers
    try:
        # Handle abbreviated hex patterns from newer log formats (2025+)
        if re.match(r'^0x[0-9a-f]+(\s+0x[0-9a-f]+)*$', improved_event or '', re.IGNORECASE):
            # Parse hex pattern like "0x28 0x02" or "0x01"
            hex_parts = improved_event.split()
            if len(hex_parts) >= 1:
                try:
                    main_type = int(hex_parts[0], 16)
                    # Handle specific abbreviated patterns for newer formats
                    if main_type == 0x28:  # Battery CAN Link Up
                        if len(hex_parts) >= 2:
                            module_num = int(hex_parts[1], 16)
                            improved_event = f"Module {module_num:02d} CAN Link Up"
                        else:
                            improved_event = "Battery CAN Link Up"
                        improved_conditions = None
                        was_modified = True
                        modification_type = "hex_pattern_expansion"
                        if verbosity_level >= 2 and logger:
                            logger.debug(f"Hex pattern expanded: {original_event} → {improved_event} (needs Gen2 optimization)")
                    elif main_type == 0x29:  # Battery CAN Link Down
                        if len(hex_parts) >= 2:
                            module_num = int(hex_parts[1], 16)
                            improved_event = f"Module {module_num:02d} CAN Link Down"
                        else:
                            improved_event = "Battery CAN Link Down"
                        improved_conditions = None
                        was_modified = True
                        modification_type = "hex_pattern_expansion"
                        if verbosity_level >= 2 and logger:
                            logger.debug(f"Hex pattern expanded: {original_event} → {improved_event} (needs Gen2 optimization)")
                    else:
                        # Mark other unknown hex patterns
                        improved_event = f"Unknown (Type 0x{main_type:02x})"
                        if len(hex_parts) > 1:
                            data_parts = [f"0x{int(part, 16):02x}" for part in hex_parts[1:]]
                            improved_conditions = f"Data: {' '.join(data_parts)}"
                        else:
                            improved_conditions = "No additional data"
                        was_modified = True
                        modification_type = "hex_pattern_expansion"
                        if verbosity_level >= 2 and logger:
                            logger.debug(f"Hex pattern expanded: {original_event} → {improved_event} (needs Gen2 optimization)")
                except ValueError:
                    # If hex conversion fails, mark as malformed
                    improved_event = f"Unknown - {improved_event}"
                    improved_conditions = "Malformed hex pattern"
                    was_modified = True
                    modification_type = "malformed_hex_handling"
                    if verbosity_level >= 2 and logger:
                        logger.debug(f"Malformed hex handled: {original_event} → {improved_event} (needs Gen2 optimization)")

        # Handle single character entries (likely corrupted)
        elif improved_event and len(improved_event) == 1 and improved_event.isalpha():
            improved_event = f"Unknown - Single character: {improved_event}"
            improved_conditions = "Possibly corrupted entry"
            was_modified = True
            modification_type = "corrupted_entry_handling"
            if verbosity_level >= 2 and logger:
                logger.debug(f"Corrupted entry handled: {original_event} → {improved_event} (needs Gen2 optimization)")

    except (ValueError, AttributeError, IndexError):
        # If parsing fails, keep original format
        pass

    # Determine if this entry contains JSON data
    has_json_data = json_data is not None

    return improved_event, improved_conditions, json_data, has_json_data, was_modified, modification_type


def determine_log_level(message: str) -> str:
    """Determine log level based on message content patterns"""
    if not message:
        return 'UNKNOWN'

    message_upper = message.upper()

    # Explicit level indicators (check for redundant prefixes)
    if message.startswith('DEBUG:'):
        return 'DEBUG'
    elif message.startswith('INFO:'):
        return 'INFO'
    elif message.startswith('ERROR:') or message.startswith('FAULT:'):
        return 'ERROR'
    elif message.startswith('WARNING:') or message.startswith('WARN:'):
        return 'WARNING'

    # Error patterns
    if any(pattern in message_upper for pattern in [
        'ERROR', 'FAULT', 'FAILED', 'FAILURE', 'CRITICAL', 'ALARM',
        'ABORT', 'EXCEPTION', 'TIMEOUT'
    ]):
        return 'ERROR'

    # Warning patterns
    if any(pattern in message_upper for pattern in [
        'WARNING', 'WARN', 'CAUTION', 'OVERTEMP', 'UNDERVOLT', 'OVERVOLT'
    ]):
        return 'WARNING'

    # State change patterns (important operational states)
    if any(pattern in message_upper for pattern in [
        'RIDING', 'DISARMED', 'CHARGING', 'ARMED', 'STANDBY',
        'POWER ON', 'POWER OFF', 'SLEEP', 'WAKE', 'BOOT',
        'STARTUP', 'SHUTDOWN', 'CONNECTED', 'DISCONNECTED'
    ]):
        return 'STATE'

    # System/informational patterns
    if any(pattern in message_upper for pattern in [
        'MODULE', 'SEVCON', 'CONTACTOR', 'TEMPERATURE', 'VOLTAGE',
        'CURRENT', 'BATTERY', 'MOTOR', 'CONFIG', 'SETTING'
    ]):
        return 'INFO'

    # Debug patterns (verbose/detailed info)
    if any(pattern in message_upper for pattern in [
        'DEBUG', 'TRACE', 'VERBOSE', 'DETAIL'
    ]):
        return 'DEBUG'

    # Default to INFO for unmatched messages
    return 'INFO'


# Levels set by what an event means, for events whose text would otherwise
# reach the keyword match in determine_log_level() with the wrong level
# (analysis/log_level_rules.md). Each pattern covers only the events of its
# rule. Checked in order, on entries the decoder gave no level; an event that
# matches none falls through to determine_log_level().
EVENT_LOG_LEVEL_RULES = tuple((rule, re.compile(pattern), level) for rule, pattern, level in (
    # CAN bus error counters: the controller retries, not a fault on its own.
    ('can-bus-error', r'^CAN\d+ (ACK|BIT\d+|FORM|STUFF|CRC) error\b', 'WARNING'),
    # Charger interface board on/off reports, routine where present.
    ('cib-routine', r'^(Disabling CIB for non-timeout reason|CIB timeout: \d+ ms)', 'INFO'),
    # A legacy charger fault ending (the "fault set" side stays ERROR).
    ('charger-fault-cleared', r'^CHARGER \d+: [A-Za-z]+ fault cleared$', 'INFO'),
    # Stored data unreadable, recovered by resetting to defaults.
    ('read-failed-reset-defaults', r'^(Stats Read Failed, Resetting All Stats to Defaults'
                                   r'|Settings Read Failed, Resetting All Settings to Defaults'
                                   r'|Odometer Read Failed, Resetting to \d+ km)', 'WARNING'),
    # Controller restart to clear a fault.
    ('sevcon-restart', r'^(Restarting Sevcon to clear (cutout fault|charge Fault|Fault)'
                       r'|Sevcon Failed To Fully Precharge)', 'WARNING'),
    # A failed step being retried or recovered.
    ('retrying', r'^(Attempting to recover from Charge Fault'
                 r'|Turn off command mode on RN-?\d+ failed after \d+\s+retries, toggling reset pin'
                 r'|Accelerometer Selftest Failed, retrying'
                 r'|Precharge timeout on mod \d+, retrying)', 'WARNING'),
    # Normal firmware or settings steps; "default" contains "fault".
    ('default-word', r'^(Updating bank bootable/default settings\.\.\.'
                     r'|bank bootable/default settings updated\.'
                     r'|Making bank \d+ default boot bank on BMS \d+'
                     r'|Successfully Reset Settings to Defaults)', 'INFO'),
    # Faults or error counters being cleared.
    ('errors-cleared', r'^(All Errors Cleared\.\.\. Restarting'
                       r'|Faults cleared with clear_fault command'
                       r'|Enabled bms \d+ clear faults flag'
                       r'|Clearing fw update fw_update_failed flag'
                       r'|JIB: Charge Tank resetting errors)', 'INFO'),
    # Normal bootloader step; matched only on "timeout".
    ('watchdog-setup', r'^Setting watchdog timeout to \d+ seconds to allow bootloader time to start', 'INFO'),
    # A Gen3 fault that came and went since the last fault report.
    ('set-and-cleared', r'^Fault set & cleared since last time faults logged: ', 'WARNING'),
    # Contactor opened for a non-critical reason (also inside damaged text).
    ('non-critical-contactor', r'(?i)non critical contactor open', 'WARNING'),
    # Bluetooth module setup; not a vehicle fault.
    ('bluetooth', r'^RN-?\d+ (configuration FAILED|autoconnect sequence failed after \d+\s+retries)', 'WARNING'),
    # Dash communication; not a vehicle fault.
    ('dash-comms', r'^Failed to send nav pkt to dash', 'WARNING'),
    # Why the last reset happened, reported after the reboot: WARNING. For a
    # Hard Fault the crash itself is already logged at ERROR, as "Hard Fault
    # Exception Occured." or "Hard Fault Interrupt Occured.", 9 to 29 entries
    # before this report (1,317 of 1,323 reports), so one crash is one Error.
    ('soft-reset-crash', r'^\s*CPU Soft Reset:\s+Hard Fault', 'WARNING'),
    ('soft-reset-other', r'^\s*CPU Soft Reset:\s+(Key cycle from (charge fault|critical error) shutdown'
                         r'|Failed to Hibernate|Hibernate Aborted)', 'WARNING'),
    # ABS warning lamp (Bosch SILA, Sicherheitslampe).
    ('abs-sila', r'^ABS SILA reporting an error', 'WARNING'),
    # MBB type 0x3A, "Low Chassis Isolation N KOhms to cell N": the bike
    # reporting low isolation resistance to the chassis (0-100 kOhms).
    ('low-chassis-isolation', r'^Low Chassis Isolation$', 'WARNING'),
))


# TXT writer units, by the last "_"-separated part of a structured_data key
# ("max_chg_amps" ends in "amps"). Only a whole ending counts: letters inside
# a word ("max", "temp") give no unit.
TXT_UNIT_BY_KEY_ENDING = {
    'percent': '%', 'pct': '%',
    'celsius': '\u00b0C', 'c': '\u00b0C',
    'amps': 'A', 'a': 'A', 'ma': 'mA',
    'millivolts': 'mV', 'mv': 'mV', 'volts': 'V', 'v': 'V',
    'mah': 'mAh',
    'kmh': 'km/h', 'km': 'km',
    'seconds': 's', 'watts': 'W', 'rpm': 'rpm', 'hz': 'Hz',
    'ohms': '\u03a9',
    'percentage': '%',
    'mwh': 'mWh', 'uohm': '\u00b5\u03a9',
}
# Endings of two "_"-separated parts ("old_capacity_microamp_hours" ends in
# "microamp_hours"; "amp_hours" alone gives no unit). Checked before the
# one-part endings.
TXT_UNIT_BY_KEY_ENDING_2 = {
    'microamp_hours': '\u00b5Ah',
}

# TXT writer units for keys whose ending does not give the right one. Checked
# before the endings.
TXT_UNIT_BY_KEY = {
    'voltage_max': 'mV',                # legacy SOC, mV (voltage_max_volts is V)
    'voltage_min_1': 'mV',
    'voltage_min_2': 'mV',
    'voltage_ac': 'V',                  # charger AC voltage
    'value_a': '',                      # Queue Full, a count, not amps
    'balance_or_current': '',           # legacy SOC, a balance count or a current
    # Gen3 MBB charging schedule windows, minutes ("min" alone could also
    # mean a minimum, so these keys are named one by one)
    'schedule_window_a_start_min': 'min',
    'schedule_window_a_duration_min': 'min',
    'schedule_window_b_start_min': 'min',
    'schedule_window_b_duration_min': 'min',
}


# Reserved slots of a record ("zero_a", "reserved_zero_c"): not readings, so
# no unit, whatever the letter.
TXT_NO_UNIT_KEY = re.compile(r'^(reserved_)?zero_[a-d]$')
# A percentage numbered by its position ("soc_percent_2").
TXT_NUMBERED_PERCENT_KEY = re.compile(r'_percent_\d+$')


def txt_unit(key: str, value) -> str:
    """Unit the TXT writer prints after a structured_data value: none for a
    reserved slot, else from TXT_UNIT_BY_KEY, else % for a numbered
    percentage, else from the key's last "_"-separated part. A flag (bool)
    has none."""
    if isinstance(value, bool) or TXT_NO_UNIT_KEY.match(key.lower()):
        return ''
    if key in TXT_UNIT_BY_KEY:
        return TXT_UNIT_BY_KEY[key]
    if TXT_NUMBERED_PERCENT_KEY.search(key.lower()):
        return '%'
    parts = key.lower().split('_')
    if len(parts) > 2 and '_'.join(parts[-2:]) in TXT_UNIT_BY_KEY_ENDING_2:
        return TXT_UNIT_BY_KEY_ENDING_2['_'.join(parts[-2:])]
    head, sep, ending = key.lower().rpartition('_')
    return TXT_UNIT_BY_KEY_ENDING.get(ending, '') if sep and head else ''


# Text output: a fixed number of decimals for a key of one event, with its unit
# ((event, key) -> (format spec, unit)). The JSON keeps the full value.
TXT_FORMAT_BY_EVENT_KEY = {
    ('Discharge level', 'current_amps'): ('.1f', 'A'),   # legacy BMS, value to 0.001 A
}


def event_rule_log_level(message: str):
    """Level from EVENT_LOG_LEVEL_RULES for the event text, or None."""
    for _rule, pattern, level in EVENT_LOG_LEVEL_RULES:
        if pattern.search(message or ''):
            return level
    return None


def event_log_level(message: str) -> str:
    """Level for an entry the decoder gave none: the event rules, else the
    keyword match in determine_log_level()."""
    return event_rule_log_level(message) or determine_log_level(message)


# noinspection PyMissingOrEmptyDocstring
class BinaryTools:
    """
    Utility class for dealing with serialised data from the Zero's
    """

    TYPES = {
        'int8': 'b',
        'uint8': 'B',
        'int16': 'h',
        'uint16': 'H',
        'int32': 'l',
        'uint32': 'L',
        'int64': 'q',
        'uint64': 'Q',
        'float': 'f',
        'double': 'd',
        'char': 's',
        'bool': '?'
    }

    TYPE_CONVERSIONS = {
        'int8': int,
        'uint8': int,
        'int16': int,
        'uint16': int,
        'int32': int,
        'uint32': int,
        'int64': int,
        'uint64': int,
        'float': float,
        'double': float,
        'char': None,  # chr
        'bool': bool
    }

    @classmethod
    def unpack(cls,
               type_name: str,
               buff: bytearray,
               address: int,
               count=1, offset=0) -> Union[bytearray, int, float, bool]:
        # noinspection PyAugmentAssignment
        buff = buff + bytearray(32)
        type_key = type_name.lower()
        type_char = cls.TYPES[type_key]
        type_convert = cls.TYPE_CONVERSIONS[type_key]
        type_format = '<{}{}'.format(count, type_char)
        unpacked = struct.unpack_from(type_format, buff, address + offset)[0]
        if type_convert:
            # if count > 1:
            #     return [type_convert(each) for each in unpacked]
            # else:
            return type_convert(unpacked)
        else:
            return unpacked

    @classmethod
    def unpack_fit(cls,
                   type_name: str,
                   buff: bytearray,
                   address: int,
                   count=1, offset=0):
        """unpack(), or None when the field does not lie wholly inside buff.

        unpack() pads every buffer with zero bytes, so a field read beyond the
        end of a short record decodes as 0 (or as a partial value) instead of
        saying that the record never held it. Decoders of records that the
        firmware writes at more than one length use this for every field: a
        field the record holds decodes exactly as unpack() would."""
        size = struct.calcsize('<{}{}'.format(count, cls.TYPES[type_name.lower()]))
        if address + offset + size > len(buff):
            return None
        return cls.unpack(type_name, buff, address, count, offset)

    @staticmethod
    def not_fill(value, *fills):
        """value, or None when it is one of the given unwritten-fill raw
        values (all bits set, or the signed maximum 0x7FFFFFFF the firmware
        leaves in a field it never wrote)."""
        return None if value is not None and value in fills else value

    @staticmethod
    def le_fit(buff, start: int, length: int):
        """Little-endian unsigned integer of buff[start:start + length], or
        None when those bytes are not all inside buff (a slice would silently
        return fewer bytes and a partial value)."""
        if start < 0 or start + length > len(buff):
            return None
        return int.from_bytes(bytes(buff[start:start + length]), 'little')

    @staticmethod
    def unescape_block(data):
        start_offset = 0

        escape_offset = data.find(b'\xfe')

        while escape_offset != -1:
            escape_offset += start_offset
            if escape_offset + 1 < len(data):
                if data[escape_offset + 1] == 0:
                    raise UnescapeError(f'0xfe 0x00 pair at offset {escape_offset}')
                data[escape_offset] = data[escape_offset] ^ data[escape_offset + 1] - 1
                data = data[0:escape_offset + 1] + data[escape_offset + 2:]
            start_offset = escape_offset + 1
            escape_offset = data[start_offset:].find(b'\xfe')

        return data

    @staticmethod
    def decode_str(log_text_segment: bytearray, encoding='utf-8') -> str:
        """Decodes UTF-8 strings from a test segment, ignoring any errors"""
        return log_text_segment.decode(encoding=encoding, errors='ignore')

    @classmethod
    def unpack_str(cls, log_text_segment: bytearray, address, count=1, offset=0,
                   encoding='utf-8') -> str:
        """Unpacks and decodes UTF-8 strings from a test segment, ignoring any errors"""
        unpacked = cls.unpack('char', log_text_segment, address, count, offset)
        return cls.decode_str(unpacked.partition(b'\0')[0], encoding=encoding)

    @staticmethod
    def is_printable(bytes_or_str: str) -> bool:
        return all(c in string.printable for c in bytes_or_str)

    @classmethod
    def bms_discharge_level_binary(cls, x):
        # Enhanced BMS discharge decoder with state names and better formatting
        state_names = {
            0x01: 'Bike On',
            0x02: 'Charge',
            0x03: 'Idle'
        }
        return {
            'event': 'BMS Discharge Level',
            'conditions':
                '{AH:03.0f}Ah, SOC:{SOC:3d}%, I:{I:+4.0f}A, State:{STATE}, '
                'LowCell:{L}mV, HighCell:{H}mV, Balance:{B:+4d}mV, UnloadedCell:{l}mV, '
                'PackTemp:{PT:3d}°C, BMSTemp:{BT:3d}°C, PackV:{PV:6.1f}V'.format(
                    AH=trunc(BinaryTools.unpack('uint32', x, 0x06) / 1000000.0),
                    SOC=BinaryTools.unpack('uint8', x, 0x0a),
                    I=trunc(BinaryTools.unpack('int32', x, 0x10) / 1000000.0),
                    STATE=state_names.get(BinaryTools.unpack('uint8', x, 0x0f), f'Unknown({BinaryTools.unpack("uint8", x, 0x0f)})'),
                    L=BinaryTools.unpack('uint16', x, 0x0),
                    H=BinaryTools.unpack('uint16', x, 0x02),
                    B=BinaryTools.unpack('uint16', x, 0x02) - BinaryTools.unpack('uint16', x, 0x0),
                    l=BinaryTools.unpack('uint16', x, 0x14),
                    PT=BinaryTools.unpack('int8', x, 0x04),
                    BT=BinaryTools.unpack('int8', x, 0x05),
                    PV=BinaryTools.unpack('uint32', x, 0x0b) / 1000.0)
        }

    @classmethod
    def bms_unknown_type_5(cls, x):
        """BMS Unknown Type 5 - raw hex display"""
        hex_data = ' '.join(f'{b:02x}' for b in x[:min(16, len(x))])
        return {
            'event': 'BMS Unknown Type 5',
            'conditions': f'Unknown: {hex_data}'
        }

    @classmethod
    def bms_unknown_type_14(cls, x):
        """BMS Unknown Type 14 - raw hex display"""
        hex_data = ' '.join(f'{b:02x}' for b in x[:min(16, len(x))])
        return {
            'event': 'BMS Unknown Type 14',
            'conditions': f'Unknown: {hex_data}'
        }

    @classmethod
    def mbb_bt_rx_buffer_overflow(cls, x):
        """MBB BT RX Buffer Overflow"""
        hex_data = ' '.join(f'{b:02x}' for b in x[:min(16, len(x))])
        return {
            'event': 'MBB BT RX Buffer Overflow',
            'conditions': f'Data: {hex_data}'
        }


vin_length = 17
vin_guaranteed_prefix = '538'


def is_vin(vin: str):
    """Whether the string matches a Zero VIN."""
    return (BinaryTools.is_printable(vin)
            and len(vin) == vin_length
            and vin.startswith(vin_guaranteed_prefix))


vin_valid_prefixes = ('538', 'PAG')
vin_charset_re = re.compile(r'^[A-HJ-NPR-Z0-9]{17}$')
# FMVSS 565 / SAE J853 position-9 check digit: weights per position, and
# A-Z -> 1-9 transliteration skipping I/O/Q (never appear in a real VIN,
# reserved to avoid confusion with 1/0).
_vin_check_digit_weights = [8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2]
_vin_transliteration = {}
for _i, _c in enumerate('ABCDEFGH'):
    _vin_transliteration[_c] = _i + 1
for _i, _c in enumerate('JKLMN'):
    _vin_transliteration[_c] = _i + 1
_vin_transliteration['P'] = 7
_vin_transliteration['R'] = 9
for _i, _c in enumerate('STUVWXYZ'):
    _vin_transliteration[_c] = _i + 2
for _d in '0123456789':
    _vin_transliteration[_d] = int(_d)


def is_valid_vin_checksum(vin: str) -> bool:
    """Full VIN validation: 17-char charset (excludes I/O/Q), a recognized
    Zero WMI prefix (538 or PAG), and a correct FMVSS 565 check digit at
    position 9. Stricter than is_vin() above, which only checks shape -
    used where a false positive would misroute or mislabel a file rather
    than just fail to find one (e.g. distinguishing a genuine Gen3 header
    VIN at a specific byte offset from coincidentally VIN-shaped bytes).
    See analysis/atomicdog_gen3_test.md and analysis/vin_checkdigit.md."""
    if not vin or len(vin) != vin_length:
        return False
    vin = vin.upper()
    if not vin_charset_re.match(vin):
        return False
    if not vin.startswith(vin_valid_prefixes):
        return False
    try:
        total = sum(_vin_transliteration[c] * w
                    for c, w in zip(vin, _vin_check_digit_weights))
    except KeyError:
        return False
    remainder = total % 11
    check_digit = 'X' if remainder == 10 else str(remainder)
    return check_digit == vin[8]


# noinspection PyMissingOrEmptyDocstring
class LogFile:
    """
    Wrapper for our raw log file
    """

    def __init__(self, file_path: str, logger=None):
        self.file_path = file_path
        self._data = bytearray()
        self.reload()
        self.log_type = self.get_log_type()
        self.has_classic_vin = self.get_has_classic_vin()

    def reload(self):
        with open(self.file_path, 'rb') as f:
            self._data = bytearray(f.read())

    def index_of_sequence(self, sequence, start=None):
        try:
            return self._data.index(sequence, start)
        except ValueError:
            return None

    def indexes_of_sequence(self, sequence, start=None):
        result = []
        last_index = self.index_of_sequence(sequence, start)
        while last_index is not None:
            result.append(last_index)
            last_index = self.index_of_sequence(sequence, last_index + 1)
        return result

    def unpack(self, type_name, address, count=1, offset=0):
        return BinaryTools.unpack(type_name, self._data, address + offset,
                                  count=count)

    def decode_str(self, address, count=1, offset=0, encoding='utf-8'):
        return BinaryTools.decode_str(BinaryTools.unpack('char', self._data, address + offset,
                                                         count=count), encoding=encoding)

    def unpack_str(self, address, count=1, offset=0, encoding='utf-8') -> str:
        """Unpacks and decodes UTF-8 strings from a test segment, ignoring any errors"""
        unpacked = self.unpack('char', address, count, offset)
        return BinaryTools.decode_str(unpacked.partition(b'\0')[0], encoding=encoding)

    def is_printable(self, address, count=1, offset=0) -> bool:
        unpacked = self.unpack('char', address, count, offset).decode('utf-8', 'ignore')
        return BinaryTools.is_printable(unpacked) and len(unpacked) == count

    def extract(self, start_address, length, offset=0):
        return self._data[start_address + offset:
                          start_address + length + offset]

    def raw(self):
        return bytearray(self._data)

    def require_length(self, end, what):
        """Raise UnreadableLogError if the file ends before byte offset `end`.
        The classic header readers use fixed offsets; on a truncated file they
        used to run off the buffer and surface as a bare struct.error."""
        if len(self._data) < end:
            raise UnreadableLogError(
                'Cannot decode %s: the file is only %d bytes, but reading %s needs at '
                'least %d bytes (truncated or not a classic Zero log)'
                % (os.path.basename(self.file_path), len(self._data), what, end))

    def describe_no_entries(self):
        """Reason, for a message, why a file holds no log entries."""
        d = self._data
        name = os.path.basename(self.file_path)
        if len(d) == 0:
            return 'Cannot decode %s: the file is empty' % name
        if d.count(0xff) == len(d):
            return ('Cannot decode %s: the file is an erased flash image (all %d bytes are 0xFF), '
                    'there is no log data in it' % (name, len(d)))
        if d.count(0x00) == len(d):
            return 'Cannot decode %s: the file is all zero bytes (%d), there is no log data in it' % (name, len(d))
        sample = bytes(d[:4096])
        printable = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13))
        if printable >= 0.95 * len(sample):
            return ('Cannot decode %s: the file is text (starts %r), not a Zero binary log; '
                    'only the binary .bin download can be decoded' % (name, bytes(sample[:24]).decode('ascii', 'replace')))
        return ('Cannot decode %s: no log entries found (no event log header and no 0xB2 entry '
                'marker in %d bytes); this is not a Zero binary log or its entry area is erased or damaged'
                % (name, len(d)))

    log_type_mbb = 'MBB'
    log_type_bms = 'BMS'
    log_type_unknown = 'Unknown Type'

    def get_log_type(self):
        # FST/Gen3 files: the device name in the un-escaped header entry, so
        # an escape byte or a byte lost in download does not change the type.
        if Gen2.is_fst_platform_file(self._data):
            fst_type = Gen2.fst_log_type(self._data)
            if fst_type:
                return fst_type
        log_type = None
        if self.is_printable(0x000, count=3):
            log_type = self.unpack_str(0x000, count=3)
        elif self.is_printable(0x00d, count=3):
            log_type = self.unpack_str(0x00d, count=3)
        elif self.log_type_mbb in self.file_path.upper():
            log_type = self.log_type_mbb
        elif self.log_type_bms in self.file_path.upper():
            log_type = self.log_type_bms
        if log_type not in [self.log_type_mbb, self.log_type_bms]:
            log_type = self.log_type_unknown
        return log_type

    def get_header_log_type(self):
        """'MBB' or 'BMS' as the file's own header gives it, or None: what
        get_log_type reads before it falls back to the file name. Text at
        0x000 or 0x00d that is not MBB or BMS (log text, or the build date of
        the 131,072-byte layout) gives None here."""
        if Gen2.is_fst_platform_file(self._data):
            fst_type = Gen2.fst_log_type(self._data)
            if fst_type:
                return fst_type
        for address in (0x000, 0x00d):
            if self.is_printable(address, count=3):
                text = self.unpack_str(address, count=3)
                return text if text in (self.log_type_mbb, self.log_type_bms) else None
        return None

    def get_filename_log_type(self):
        """'MBB' or 'BMS' when the file name carries exactly one of the two
        marks, else None."""
        name = os.path.basename(self.file_path).upper()
        marks = [t for t in (self.log_type_mbb, self.log_type_bms) if t in name]
        return marks[0] if len(marks) == 1 else None

    def is_mbb(self):
        return self.log_type == self.log_type_mbb

    def is_bms(self):
        return self.log_type == self.log_type_bms

    def is_unknown(self):
        return self.log_type == self.log_type_unknown

    def get_has_classic_vin(self):
        """True if a real, FMVSS 565 checksum-valid VIN sits at either
        known classic-layout offset (0x240 or 0x252), independent of
        get_log_type()'s own fragile magic-string/filename detection.
        Guarded by size the same way get_version_and_header()'s own
        _legacy_vin_present() is: these offsets are only meaningful, and
        only safe to read, on the classic 262144-byte layout. A file
        this returns True for is, by construction, one
        get_version_and_header() would also classify REV0/REV1 (it uses
        the same two offsets to do so) - this only exists so dispatch
        can use that same fact when log_type's own detection missed it.
        See analysis/mbb_dispatch_fix.md."""
        if len(self._data) < 0x252 + vin_length:
            return False
        v0 = self.unpack_str(0x240, count=vin_length)
        v1 = self.unpack_str(0x252, count=vin_length)
        return is_valid_vin_checksum(v0) or is_valid_vin_checksum(v1)

    def get_filename_vin(self):
        """The first VIN in the file name that passes the check digit
        (is_valid_vin_checksum), upper-cased, or None. File names are
        user-supplied, so a shape match alone is not used."""
        return filename_vin(os.path.basename(self.file_path))


_vin_window_re = re.compile(r'(?=([A-HJ-NPR-Z0-9]{17}))')


def filename_vin(name: str):
    """The first 17-character run in name that is a valid VIN, or None."""
    for candidate in _vin_window_re.findall((name or '').upper()):
        if is_valid_vin_checksum(candidate):
            return candidate
    return None


def convert_mv_to_v(milli_volts: int) -> float:
    return milli_volts / 1000.0


def convert_ratio_to_percent(numerator: Union[int, float], denominator: Union[int, float]) -> float:
    return numerator * 100 / denominator if denominator != 0 else 0


def text_or_na(value, spec: str = '') -> str:
    """Conditions-text form of a value that may be None (a field the record
    does not hold): 'n/a', as the other conditions strings already print it."""
    return 'n/a' if value is None else format(value, spec)


def none_if_any_none(func, *values):
    """func(*values), or None when any input is None."""
    return None if any(v is None for v in values) else func(*values)


def convert_bit_to_on_off(bit: int) -> str:
    return 'On' if bit else 'Off'


def hex_of_value(value):
    if isinstance(value, str):
        return value
    if isinstance(value, float):
        return value.hex()
    if isinstance(value, bytearray):
        return value.hex()
    if isinstance(value, bytes):
        return value.hex()
    return str(value)


def display_bytes_hex(x: Union[List[int], bytearray, bytes, str]):
    byte_values = bytearray(x, 'utf8') if isinstance(x, str) else x
    return ' '.join(['0x{:02x}'.format(c) for c in byte_values])


EMPTY_CSV_VALUE = ''
CSV_DELIMITER = ';'


def print_value_tabular(value, omit_units=False):
    """Stringify the value for CSV/TSV; treat None as empty text."""
    if value is None:
        return EMPTY_CSV_VALUE
    if isinstance(value, str) and not BinaryTools.is_printable(value):
        return display_bytes_hex(value)
    if isinstance(value, int):
        return str(value)
    if isinstance(value, bytearray):
        return display_bytes_hex(value)
    if isinstance(value, float):
        return '{0:.2f}'.format(value)
    if omit_units and value is str:
        matches = re.match(r"^([0-9.]+)\s*([A-Za-z]+)$", value)
        if matches:
            return matches.group(1)

    # Clean up string values to be CSV-safe
    result = str(value)
    if isinstance(value, str):
        # Replace problematic characters that break CSV parsing
        result = result.replace('\t', ' ').replace('\n', ' ').replace('\r', ' ')
        result = result.replace(';', ':')  # Replace CSV delimiter
        # Remove non-printable characters except spaces
        result = ''.join(c for c in result if c.isprintable() or c == ' ')
        result = result.strip()

    return result


class Gen2:
    # Standing convention for how undecoded or destroyed bytes render, used by
    # every decoder that carries a raw_hex field or a corrupted span (state
    # snapshot, charger info, vehicle state telemetry tiers, and the
    # page-aware BMS walker). Two distinct cases:
    #
    # - Undecoded: bytes a decoder never attempted to interpret. Kept as a
    #   structured_data['raw_hex'] hex string (unchanged, still the real,
    #   machine-readable field JSON/CSV output sees); text output renders it
    #   as a bracketed hex dump via undecoded_hex_display().
    # - Corrupted: bytes destroyed by the FST/Gen3 BMS page marker
    #   (analysis/pattern_00f0ff00_entries_and_ecuid_outliers.md) - there is
    #   nothing to hex-dump. mark_bytes_corrupted() sets two real fields,
    #   structured_data['bytes_corrupted'] and ['corrupted_byte_count']; text
    #   output renders them as a distinct tag via corrupted_span_display().
    # - Field corrupted: a single decoded field (not the whole entry) whose
    #   own source bytes overlap the page marker (analysis/
    #   marker_masking_and_duplicate_entries.md, an earlier session's own
    #   name for that investigation). The original bytes are gone, so the
    #   value cannot be recovered or verified and is withheld rather than
    #   shown. The entry's type and timestamp are
    #   intact and every other field is trustworthy, so this is deliberately
    #   not bytes_corrupted (that flag means the entry itself is destroyed,
    #   and the coverage audit's Corrupted Entry % depends on it staying
    #   that way). The field's value is set to None (renders as an empty
    #   cell in tabular output, `null` in JSON) and its name is recorded in
    #   structured_data['corrupted_fields']; text output renders that list
    #   as a distinct tag, in the same "{corrupted: ...}" style as the
    #   entry-level tag above, via corrupted_fields_display().
    #
    # All three tags are produced centrally by the txt emitter's
    # format_structured_data() (LogData.emit_zero_compatible_decoding), which
    # every decoder using these fields relies on rather than formatting its
    # own text. This is a text-output/structured_data convention only - it
    # does not touch emit_json_decoding, which already renders structured_data
    # verbatim.
    @staticmethod
    def undecoded_hex_display(raw_bytes) -> str:
        return '{undecoded hex: %s}' % ' '.join('%02x' % b for b in raw_bytes)

    @staticmethod
    def corrupted_span_display(byte_count: int) -> str:
        return '{corrupted: %d bytes lost}' % byte_count

    @staticmethod
    def mark_bytes_corrupted(structured_data: dict, byte_count: int) -> None:
        structured_data['bytes_corrupted'] = True
        structured_data['corrupted_byte_count'] = byte_count

    @staticmethod
    def corrupted_fields_display(field_names) -> str:
        return '{corrupted: %s}' % ', '.join(field_names)

    @classmethod
    def timestamp_from_event(cls, unescaped_block, use_local_time=True, timezone_offset=None):
        timestamp = BinaryTools.unpack('uint32', unescaped_block, 0x01)
        if timestamp > 0xfff:
            # Apply timezone offset and use GMT to avoid double timezone conversion
            adjusted_timestamp = timestamp + (timezone_offset or 0)
            timestamp_corrected = gmtime(adjusted_timestamp)
            return strftime(ZERO_TIME_FORMAT, timestamp_corrected)
        else:
            return str(timestamp)

    # Raw Gen2 timestamps below this are seconds since power-on, not wall clock.
    # (2010-01-01 UTC; Zero's earliest bikes are later than that.)
    CLOCK_MIN = 1262304000
    # Wall-clock values later than this many months past today (UTC date at parse
    # time) are corrupt, not dates; kept apart from real times.
    CLOCK_FUTURE_MONTHS = 30
    # Anchor rule for backfill (see assign_legacy_times), in seconds
    ANCHOR_TOLERANCE = 60       # how far a clock value may sit out of line with its neighbour before it counts as disagreeing
    ANCHOR_AGREE_WINDOW = 600   # N agrees with N2 when N <= N2 <= N + this
    # A backfilled time must lie within this many months of the file's own
    # clock times (before the earliest, after the latest). Deliberately loose:
    # a bike can sit unused and its clock can drift.
    BACKFILL_MARGIN_MONTHS = 12
    # A forward spike (forward_spikes): 1 to FORWARD_SPIKE_MAX_ENTRIES
    # consecutive wall-clock values, in log order, each more than
    # FORWARD_SPIKE_MIN_S past both the value before them and the value
    # after them, those two within FORWARD_SPIKE_NEIGHBOUR_AGREE_S of each other.
    FORWARD_SPIKE_MIN_S = 365 * 86400
    FORWARD_SPIKE_MAX_ENTRIES = 3
    FORWARD_SPIKE_NEIGHBOUR_AGREE_S = 86400
    # A spike entry whose two neighbours are at most this far apart takes the
    # earlier neighbour's time, marked "backfilled". Backfill puts the last
    # uptime entry of a power cycle at the time of the first clock entry, and
    # entries at key-on are seldom more than this far apart.
    FORWARD_SPIKE_BACKFILL_GAP_S = 60
    # A value is no spike when at least this many other clock values of the
    # file (none of them in a spike) lie within FORWARD_SPIKE_NEIGHBOUR_AGREE_S
    # of it: the log was written on that date, as where the newest entries
    # sit next to old ones in the ring buffer
    FORWARD_SPIKE_DATE_SEEN = 20

    @staticmethod
    def utc_now():
        """Current time, UTC. A seam for tests: replace Gen2.utc_now to fix 'now'."""
        return datetime.now(timezone.utc)

    @classmethod
    def clock_max(cls, now=None):
        """Latest raw wall-clock epoch still accepted as a date: the end of the UTC
        day that is CLOCK_FUTURE_MONTHS after the UTC date of `now` (default: now).
        A day that does not exist in the target month (31 August plus 6 months)
        becomes the last day of that month."""
        d = (now or cls.utc_now()).astimezone(timezone.utc).date()
        month_index = d.year * 12 + (d.month - 1) + cls.CLOCK_FUTURE_MONTHS
        year, month = month_index // 12, month_index % 12 + 1
        day = min(d.day, calendar.monthrange(year, month)[1])
        return calendar.timegm((year, month, day, 23, 59, 59))

    @staticmethod
    def shift_months(epoch, months):
        """The UTC epoch `months` calendar months after (or, if negative,
        before) `epoch`, same time of day. A day that does not exist in the
        target month becomes the last day of that month."""
        t = gmtime(epoch)
        month_index = t.tm_year * 12 + (t.tm_mon - 1) + months
        year, month = month_index // 12, month_index % 12 + 1
        day = min(t.tm_mday, calendar.monthrange(year, month)[1])
        return calendar.timegm((year, month, day, t.tm_hour, t.tm_min, t.tm_sec))

    # VIN position 10 model-year codes. A clock value before 1 January of
    # (model year - 2) cannot be real on that bike.
    VIN_MODEL_YEARS = dict(zip('ABCDEFGHJKLMNPRSTVWXY', range(2010, 2031)))
    VIN_CLOCK_FLOOR_YEARS_BEFORE = 2

    @classmethod
    def vin_clock_floor(cls, vin):
        """Earliest raw wall-clock epoch accepted as a date for a bike with
        this VIN: 1 January (UTC) of its model year minus 2, never below
        CLOCK_MIN. None when the VIN fails the check digit or its model-year
        code is not known (the caller then keeps CLOCK_MIN)."""
        if not vin or not is_valid_vin_checksum(vin):
            return None
        year = cls.VIN_MODEL_YEARS.get(vin.upper()[9])
        if year is None:
            return None
        return max(cls.CLOCK_MIN, calendar.timegm((year - cls.VIN_CLOCK_FLOOR_YEARS_BEFORE, 1, 1, 0, 0, 0)))

    @classmethod
    def backfill_window(cls, clock_epochs, now=None, clock_floor=None):
        """(earliest, latest) UTC epoch a backfilled time may take: the file's
        earliest clock time minus BACKFILL_MARGIN_MONTHS to its latest plus
        BACKFILL_MARGIN_MONTHS, inside the clock floor (CLOCK_MIN unless a
        later clock_floor is given) and clock_max(now). With no clock times
        it is the clock floor to clock_max(now)."""
        lo, hi = max(cls.CLOCK_MIN, clock_floor or cls.CLOCK_MIN), cls.clock_max(now)
        if clock_epochs:
            lo = max(lo, cls.shift_months(min(clock_epochs), -cls.BACKFILL_MARGIN_MONTHS))
            hi = min(hi, cls.shift_months(max(clock_epochs), cls.BACKFILL_MARGIN_MONTHS))
        return lo, hi

    @classmethod
    def forward_spikes(cls, values):
        """Entries in a forward spike. values: (index, raw) in log order, each
        raw a wall-clock value (at least CLOCK_MIN). A spike is 1 to
        FORWARD_SPIKE_MAX_ENTRIES consecutive values, each more than
        FORWARD_SPIKE_MIN_S past both the value before the group and the
        value after it, those two within FORWARD_SPIKE_NEIGHBOUR_AGREE_S of
        each other. Returns {index: (index before, index after)} for every
        entry in a spike."""
        out = {}
        jump = cls.FORWARD_SPIKE_MIN_S
        j = 1
        while j < len(values):
            before = values[j - 1][1]
            k = j
            while k < len(values) and k - j <= cls.FORWARD_SPIKE_MAX_ENTRIES and values[k][1] > before + jump:
                k += 1
            if k == j or k - j > cls.FORWARD_SPIKE_MAX_ENTRIES or k >= len(values):
                j += 1
                continue
            after = values[k][1]
            if abs(after - before) > cls.FORWARD_SPIKE_NEIGHBOUR_AGREE_S \
                    or not all(values[m][1] > after + jump for m in range(j, k)):
                j += 1
                continue
            for m in range(j, k):
                out[values[m][0]] = (values[j - 1][0], values[k][0])
            j = k
        return out

    @staticmethod
    def format_uptime(seconds):
        """Seconds since power-on, shown as +H:MM:SS."""
        return '+%d:%02d:%02d' % (seconds // 3600, (seconds % 3600) // 60, seconds % 60)

    @classmethod
    def _place_legacy_times(cls, collected, kind, lo, raws=None):
        """One pass of assign_legacy_times: power cycles and backfill for the
        current kinds. Entries of kind 'invalid' (and entries with no raw
        timestamp) take no part. Returns (epoch, source, rejected): epoch and
        source per entry, and the uptime entries that could not be placed
        inside the window. raws: the raw value per entry to place with
        (default: each payload's original_timestamp)."""
        n = len(collected)
        if raws is None:
            raw_of = lambda i: collected[i][1]['original_timestamp']
        else:
            raw_of = lambda i: raws[i]

        # Power cycles, in log order
        cycle = [0] * n
        cid = 0
        prev_kind = None
        prev_uptime = None
        for i in range(n):
            k = kind[i]
            if k is None or k == 'invalid':
                cycle[i] = cid
                continue
            if k == 'uptime':
                raw = raw_of(i)
                if prev_kind == 'clock' or (prev_kind == 'uptime' and raw < prev_uptime):
                    cid += 1
                prev_uptime = raw
            cycle[i] = cid
            prev_kind = k

        # Backfill. A is the first clock entry of a cycle that has uptime entries before
        # it, N the next clock entry in that cycle, N2 the clock entry after N (in the
        # same cycle or the next one), P the last dated entry before the cycle in log
        # order (invalid and undated entries ignored). "N agrees with N2" means
        # N <= N2 <= N + ANCHOR_AGREE_WINDOW, and holds when N has no N2. A is rejected
        # as the anchor only when its neighbours agree with each other and disagree
        # with it:
        #   future outlier: A > N + ANCHOR_TOLERANCE, and N >= P - ANCHOR_TOLERANCE (or
        #                   there is no P), and N agrees with N2;
        #   past outlier:   A < P - ANCHOR_TOLERANCE, and N >= P - ANCHOR_TOLERANCE, and
        #                   N agrees with N2 (no limit on N - P: parked time is unbounded).
        # A rejected A hands the anchor to N with the same arithmetic. Otherwise A anchors,
        # whatever the forward gap, and this rule never turns a boot entry into uptime.
        # A keeps its own clock time and display either way.
        # The reference uptime R is the last uptime entry before the anchor T with
        # T - R >= lo (its power-on inside the window). Entries are placed at
        # T - (R - own uptime); one that lands before lo or after T is rejected.
        epoch = [None] * n
        source = [None] * n
        rejected = []
        groups = {}
        order = []
        for i in range(n):
            if cycle[i] not in groups:
                groups[cycle[i]] = []
                order.append(cycle[i])
            groups[cycle[i]].append(i)
            if kind[i] == 'clock':
                epoch[i] = raw_of(i)
                source[i] = 'clock'
        clocks_of = {c: [i for i in idx if kind[i] == 'clock'] for c, idx in groups.items()}
        last_dated = None
        tol = cls.ANCHOR_TOLERANCE
        for c in order:
            idx = groups[c]
            clocks = clocks_of[c]
            uptimes = [i for i in idx if kind[i] == 'uptime']
            for i in uptimes:
                source[i] = 'uptime'
            if clocks:
                first = clocks[0]
                before = [i for i in uptimes if i < first]
                if before:
                    anchor = first
                    if len(clocks) > 1:
                        a_raw, n_raw, p = raw_of(first), raw_of(clocks[1]), last_dated
                        if len(clocks) > 2:
                            n2 = raw_of(clocks[2])
                        else:
                            following = clocks_of.get(c + 1)
                            n2 = raw_of(following[0]) if following else None
                        n_agrees = n2 is None or n_raw <= n2 <= n_raw + cls.ANCHOR_AGREE_WINDOW
                        future_outlier = a_raw > n_raw + tol and (p is None or n_raw >= p - tol)
                        past_outlier = p is not None and a_raw < p - tol and n_raw >= p - tol
                        if (future_outlier or past_outlier) and n_agrees:
                            anchor = clocks[1]
                    t = raw_of(anchor)
                    reference = next((i for i in reversed(before) if t - raw_of(i) >= lo), None)
                    for i in before:
                        placed = None if reference is None else t - (raw_of(reference) - raw_of(i))
                        if placed is None or not lo <= placed <= t:
                            rejected.append(i)
                            continue
                        epoch[i] = placed
                        source[i] = 'backfilled'
            for i in idx:
                if epoch[i] is not None:
                    last_dated = epoch[i]
        return epoch, source, rejected

    # The FST/Gen3 BMS page marker (PAGE_MARKER) can land on an entry's 4
    # time bytes and overwrite their top bytes, leaving the low bytes of the
    # clock value: raw 0xF000xxxx (marker from time byte 2, low 16 bits left)
    # or 0xFFF000xx (marker from time byte 1, low 8 bits left). Per form: the
    # value with the low bits masked off, the mask, the number of surviving
    # low bits, and the index in the unescaped block (type byte 0, time bytes
    # 1-4) where the marker starts.
    MARKER_CLOCK_FORMS = ((0xF0000000, 0xFFFF0000, 16, 3), (0xFFF00000, 0xFFFFFF00, 8, 2))

    @classmethod
    def marker_clock_low_bits(cls, buf, span, raw):
        """(low bits, number of bits) for an entry whose raw time value had its
        top bytes overwritten by the page marker, or None. The value must be one
        of MARKER_CLOCK_FORMS and the marker must sit in the entry's own bytes
        in buf at the time byte that form implies. span is the entry's
        (start, length) in buf, as the walkers record it, or None."""
        if span is None or not isinstance(raw, int):
            return None
        form = next((f for f in cls.MARKER_CLOCK_FORMS if raw & f[1] == f[0]), None)
        if form is None:
            return None
        _top, mask, bits, at = form
        start, length = span
        escaped = bytes(buf[start + 2:start + length])
        pos = escaped.find(cls.PAGE_MARKER)
        if pos < 0 or cls._unescaped_index_map(escaped)[pos] != at:
            return None
        return raw & ~mask & 0xFFFFFFFF, bits

    @classmethod
    def rebuild_marker_clock(cls, low, bits, before, after):
        """The clock value an entry held before the page marker overwrote its
        top bytes: the surviving low bits under the high bits of a neighbouring
        clock value (before, after: the clock values on either side in log
        order, in the same power cycle). Of the candidates, the one nearest its
        neighbour is taken. It is accepted only when it lies between the two
        neighbours and within half the low-bit range (128 s for 8 bits,
        32,768 s for 16) of the neighbour it came from; otherwise None."""
        if before is None or after is None or before > after:
            return None
        period = 1 << bits
        best = None
        for ref in (before, after):
            base = ref - ref % period
            cand = min((base - period + low, base + low, base + period + low), key=lambda t: abs(t - ref))
            if best is None or abs(cand - ref) < best[1]:
                best = (cand, abs(cand - ref))
        cand, distance = best
        if before <= cand <= after and distance <= period // 2:
            return cand
        return None

    @classmethod
    def assign_legacy_times(cls, collected, timezone_offset=None, now=None, clock_floor=None, marker_clock=None,
                            spike_skip=None):
        """
        Give every legacy (Gen2 parse_entry) entry its time, from the raw uint32.

        A raw value below CLOCK_MIN is seconds since the bike was switched on
        (it restarts at every key-on); anything else is wall-clock epoch. The
        real date arrives part-way through each power cycle (on the entry
        after "Module 00 Registered"), so the entries before it carry only
        uptime. Entries are taken in log order, split into power cycles
        (uptime drops, or wall clock is followed by uptime), and in a cycle
        that later reaches wall-clock time T the earlier uptime entries get
        T - (reference uptime - own uptime), marked "backfilled". A cycle
        that never gets a date keeps its uptime and gets no time of day.

        Backfilled times must lie inside the file's window (backfill_window).
        The reference is the last uptime entry before T whose power-on time,
        T minus its uptime, is inside the window; usually that is simply the
        last uptime entry before T. An uptime entry that cannot be placed
        inside the window and at or before T is marked "invalid": no date,
        no part in power-cycle detection or placing other entries, and the
        cycles are worked out again without it. An uptime longer than the
        window itself cannot be real and is "invalid" from the start, as is a
        wall-clock value past clock_max.

        A wall-clock value in a forward spike (forward_spikes, judged on the
        wall-clock values in log order, page-marker values and the entries in
        spike_skip left out) is "invalid" too, so it takes no part in placing
        the others; it still counts in the backfill window. It stays as it is
        when at least FORWARD_SPIKE_DATE_SEEN other clock values, none in a
        spike or in spike_skip, lie within a day of it. Afterwards, one whose two neighbours in
        that spike test are clock values at most FORWARD_SPIKE_BACKFILL_GAP_S
        apart takes the earlier neighbour's time, marked "backfilled" (raw
        value kept as read); it still anchors nothing.
        spike_skip: indices in collected that take no part in the spike test
        (entries dropped later: copies of earlier ones, page-end splices).

        collected: list of (sort_timestamp, payload, entry_num) in log order.
        now: the moment the future limit is measured from (default: the current time).
        clock_floor: the earliest raw value accepted as a date (vin_clock_floor()
        of the file's VIN); a value from CLOCK_MIN up to it is "invalid", so it
        cannot anchor a backfill either: the next clock value in the cycle
        does. None keeps CLOCK_MIN. Backfilled times may not fall below it.
        marker_clock: {index in collected: (low bits, number of bits)} for
        entries whose time value the page marker overwrote
        (marker_clock_low_bits). After the times above are placed, each such
        entry that is still invalid is rebuilt from its neighbouring clock
        values (rebuild_marker_clock): the nearest clock entries before and
        after it in log order, with no uptime entry between them (one power
        cycle). A rebuilt entry is "clock" with payload['time_repair'] set to
        "page_marker"; it takes no part in placing other entries. One that
        cannot be rebuilt stays invalid.
        An entry whose payload holds '_placement_raw' was read again with a
        time the walk did not read (a legacy BMS text line out of step): the
        other entries are placed with '_placement_raw' in its place (None:
        the entry takes no part), exactly as before it was read again, and
        the entry then shows its own time: clock, uptime without backfill,
        or invalid. payload['_placement'] keeps (time_source, raw) as placed,
        for label_time_notes.
        Returns the same shape, with sort_timestamp a true UTC epoch (0 for
        uptime-only and timeless entries), payload['time'] the display string,
        and payload['time_source'/'raw_timestamp'/'uptime_s'/'_order'] set.
        """
        offset = timezone_offset or 0
        clock_max = cls.clock_max(now)
        floor = max(cls.CLOCK_MIN, clock_floor or cls.CLOCK_MIN)
        n = len(collected)
        own = {i for i, (_, payload, _num) in enumerate(collected) if '_placement_raw' in payload}
        raws = [payload['_placement_raw'] if i in own else payload.get('original_timestamp')
                for i, (_, payload, _num) in enumerate(collected)]
        raw_of = lambda i: raws[i]
        kind = [None] * n          # 'clock', 'uptime', 'invalid' or None (entry has no raw timestamp)
        for i in range(n):
            raw = raws[i]
            if raw is None:
                continue
            if raw < cls.CLOCK_MIN:
                kind[i] = 'uptime'
            elif floor <= raw <= clock_max:
                kind[i] = 'clock'
            else:
                kind[i] = 'invalid'
        lo, hi = cls.backfill_window([raw_of(i) for i in range(n) if kind[i] == 'clock'], now, floor)
        for i in range(n):
            if kind[i] == 'uptime' and raw_of(i) > hi - lo:
                kind[i] = 'invalid'

        # Forward spikes (after the window, which they still count in): invalid;
        # the ones with close neighbours are given a time after placement
        spike_fill = {}
        skip = set(marker_clock or {}) | set(spike_skip or ())
        spikes = cls.forward_spikes([(i, raws[i]) for i in range(n)
                                     if raws[i] is not None and raws[i] >= cls.CLOCK_MIN and i not in skip])
        seen = sorted(raws[i] for i in range(n) if kind[i] == 'clock' and i not in spikes and i not in skip)
        day = cls.FORWARD_SPIKE_NEIGHBOUR_AGREE_S
        for i, (b, a) in spikes.items():
            if kind[i] != 'clock' or i in own:
                continue
            if bisect.bisect_right(seen, raws[i] + day) - bisect.bisect_left(seen, raws[i] - day) >= cls.FORWARD_SPIKE_DATE_SEEN:
                continue
            kind[i] = 'invalid'
            if abs(raws[a] - raws[b]) <= cls.FORWARD_SPIKE_BACKFILL_GAP_S:
                spike_fill[i] = b
        spike_fill = {i: b for i, b in spike_fill.items() if kind[b] == 'clock'}

        # Entries the placement rejects become invalid; then work it all out again without them
        while True:
            epoch, source, rejected = cls._place_legacy_times(collected, kind, lo, raws)
            if not rejected:
                break
            for i in rejected:
                kind[i] = 'invalid'

        # Clock values whose top bytes the page marker overwrote
        repaired = set()
        if marker_clock:
            clock_at = [i for i in range(n) if kind[i] == 'clock']
            uptime_at = [i for i in range(n) if kind[i] == 'uptime']
            for i in sorted(marker_clock):
                if kind[i] != 'invalid':
                    continue
                j = bisect.bisect_left(clock_at, i)
                if j == 0 or j == len(clock_at):
                    continue
                b, a = clock_at[j - 1], clock_at[j]
                # an uptime entry between them starts a new power cycle
                k = bisect.bisect_left(uptime_at, b)
                if k < len(uptime_at) and uptime_at[k] < a:
                    continue
                low, bits = marker_clock[i]
                t = cls.rebuild_marker_clock(low, bits, raw_of(b), raw_of(a))
                if t is not None:
                    epoch[i] = t
                    source[i] = 'clock'
                    repaired.add(i)

        # Forward spikes with close neighbours: the earlier neighbour's time
        for i, b in spike_fill.items():
            if source[b] == 'clock' and epoch[b] is not None:
                epoch[i] = epoch[b]
                source[i] = 'backfilled'

        # Entries read again (_placement_raw): their own time, after the others are placed
        placed_epoch = list(epoch)
        for i in sorted(own):
            payload = collected[i][1]
            payload['_placement'] = (source[i] if epoch[i] is not None else kind[i], raws[i])
            raw = payload.get('original_timestamp')
            if raw is None:
                k = None
            elif raw < cls.CLOCK_MIN:
                k = 'uptime' if raw <= hi - lo else 'invalid'
            elif floor <= raw <= clock_max:
                k = 'clock'
            else:
                k = 'invalid'
            kind[i] = k
            epoch[i] = raw if k == 'clock' else None
            source[i] = 'clock' if k == 'clock' else None

        # Order key: real times by time; others sit just after the nearest earlier dated entry
        out = []
        anchor = float('-inf')
        for i, (_, payload, entry_num) in enumerate(collected):
            raw = payload.get('original_timestamp')
            if i in own:
                # its own place; the entries after it keep theirs
                order_anchor = float(epoch[i]) if epoch[i] is not None else anchor
                if placed_epoch[i] is not None:
                    anchor = float(placed_epoch[i])
            else:
                if epoch[i] is not None:
                    anchor = float(epoch[i])
                order_anchor = anchor
            if epoch[i] is not None:
                payload['time'] = strftime(ZERO_TIME_FORMAT, gmtime(epoch[i] + offset))
                payload['time_source'] = source[i]
                sort_ts = float(epoch[i])
                dated = True
            elif kind[i] == 'uptime':
                payload['time'] = cls.format_uptime(raw)
                payload['time_source'] = 'uptime'
                sort_ts = 0
                dated = False
            elif kind[i] == 'invalid':
                # no usable date: shown like an entry with no stored time
                payload['time'] = 'Unknown'
                payload['time_source'] = 'invalid'
                sort_ts = 0
                dated = False
            else:
                # no raw timestamp (a recovered or corrupted entry): leave its own text
                payload['time_source'] = None
                sort_ts = 0
                dated = False
            payload['raw_timestamp'] = raw
            payload['uptime_s'] = raw if kind[i] == 'uptime' else None
            if i in repaired:
                payload['time_repair'] = 'page_marker'
            payload['_order'] = (order_anchor, dated, i)
            out.append((sort_ts, payload, entry_num))
        return out

    # Bytes of the event log header marker (a2 a2 a2 a2). An entry next to
    # the ring-buffer seam can take its time bytes from it.
    SEAM_MARKER_BYTES = b'\xa2\xa2'
    # A run of at least WRONG_CLOCK_RUN_MIN consecutive entries past
    # clock_max, each 0 to WRONG_CLOCK_RUN_MAX_STEP seconds after the one
    # before, was written while the bike's clock was set to a wrong date:
    # the clock ran at its normal pace from a wrong starting value.
    WRONG_CLOCK_RUN_MIN = 20
    WRONG_CLOCK_RUN_MAX_STEP = 86400

    @classmethod
    def label_time_notes(cls, collected, now=None):
        """Set payload['time_note'] on invalid entries, after
        assign_legacy_times, to say why they have no usable date. The dates
        themselves are not changed.
          "seam": the time bytes hold the event log header marker
          (SEAM_MARKER_BYTES), so they come from the ring-buffer seam, not
          from a clock.
          "wrong_clock_run": the entry is in a run of at least
          WRONG_CLOCK_RUN_MIN consecutive entries in log order, all invalid
          with a raw value past clock_max(now), each raw value 0 to
          WRONG_CLOCK_RUN_MAX_STEP seconds after the one before. A "seam"
          entry keeps that note.
        collected: the (sort_timestamp, payload, entry_num) list, in log order."""
        ceiling = cls.clock_max(now)
        run = []

        def close():
            if len(run) >= cls.WRONG_CLOCK_RUN_MIN:
                for p, _raw in run:
                    if '_placement' not in p:
                        p.setdefault('time_note', 'wrong_clock_run')

        for _ts, payload, _num in collected:
            raw = payload.get('raw_timestamp')
            invalid = payload.get('time_source') == 'invalid' and raw is not None
            if invalid and cls.SEAM_MARKER_BYTES in struct.pack('<I', raw):
                payload['time_note'] = 'seam'
            # An entry whose 0xb2 the download stamp wiped took no part in
            # placing the others, so it neither joins nor breaks a run
            if payload.get('frame_repair'):
                continue
            # An entry read again (assign_legacy_times, _placement_raw) counts
            # in runs as it was placed, and gets no run note itself
            placed_source, raw = payload.get('_placement', (payload.get('time_source'), raw))
            invalid = placed_source == 'invalid' and raw is not None
            if invalid and raw > ceiling:
                if run and 0 <= raw - run[-1][1] <= cls.WRONG_CLOCK_RUN_MAX_STEP:
                    run.append((payload, raw))
                    continue
                close()
                run = [(payload, raw)]
            else:
                close()
                run = []
        close()

    # A Discharge level record whose values cannot all be readings: a cell
    # (low, high, or a non-zero unloaded cell) above 5.0 V, the high cell
    # below the low cell, SOC over 110, a pack over 135 V, or a current over
    # 1,000 A. Real rows never show any of these (low cells and low packs are
    # left alone: a deeply discharged pack can read that low). Such rows hold
    # shifted bytes or text from a misframed entry.
    DISCHARGE_LEVEL_DAMAGE_LIMITS = {'cell_mv': 5000, 'soc': 110, 'pack_mv': 135000, 'current_ua': 1_000_000_000}
    DISCHARGE_LEVEL_PACK_UNWRITTEN_MV = 1000
    DISCHARGE_LEVEL_REAL_CELL_MV = 2000

    @classmethod
    def discharge_level_damaged(cls, x):
        """True when a full-length Discharge level record fails one of the
        tests above."""
        if len(x) < 0x16:
            return False
        lim = cls.DISCHARGE_LEVEL_DAMAGE_LIMITS
        low, high = BinaryTools.unpack('uint16', x, 0x0), BinaryTools.unpack('uint16', x, 0x2)
        unloaded = BinaryTools.unpack('uint16', x, 0x14)
        return (low > lim['cell_mv'] or high > lim['cell_mv'] or unloaded > lim['cell_mv'] or high < low
                or x[0x0a] > lim['soc'] or BinaryTools.unpack('uint32', x, 0x0b) > lim['pack_mv']
                or abs(BinaryTools.unpack('int32', x, 0x10)) > lim['current_ua'])

    # The same test for the other classic battery and MBB rows: a value that
    # no real row of the type reaches marks a record whose bytes are not its
    # own (shifted bytes, text or another entry). Each bound sits in the gap
    # between the real rows and the damaged ones, measured per row type over
    # every file:
    # - a pack, switched, module or system voltage over 135 V (real rows stop
    #   below 120 V), or a capacitor voltage over 200 V (real rows reach about
    #   141 V on opening; damaged ones start above 4,000 V);
    # - a cell (or the minimum cell) over 5.0 V, or SOC over 110;
    # - a current, a current limit or a motor current over 1,000 A (real
    #   battery currents stop below 950 A, motor currents near 710 A, limits
    #   near 690 A);
    # - a precharge over 200%, or a duty cycle over 100%;
    # - motor rpm over 10,000 (real rows stop below 8,500);
    # - a pack temperature outside -50..90 C (real rows stay within
    #   -48..65 C, besides the -100 C no-reading value), or a motor,
    #   controller or ambient temperature outside -128..250 C (real rows stay
    #   within -92..200 C);
    # - an isolation resistance over 100,000 kOhm (real rows read at most
    #   100) or a cell number over 28.
    ROW_DAMAGE_LIMITS = {'volts_mv': 135000, 'capacitor_mv': 200000, 'cell_mv': 5000, 'soc': 110, 'amps': 1000, 'precharge': 200,
                         'duty': 100, 'rpm': 10000, 'pack_temp': (-50, 90), 'temp': (-128, 250),
                         'kohm': 100000, 'cell_number': 28}

    @classmethod
    def row_values_damaged(cls, volts_mv=(), capacitor_mv=(), cells_mv=(), socs=(), amps=(), precharge=(), duty=(), rpm=(),
                           pack_temps=(), temps=(), kohm=(), cell_numbers=()):
        """True when any given value (None skipped) is past its bound in
        ROW_DAMAGE_LIMITS. Values in the record's own units: mV, %, A, rpm,
        C, kOhm. Currents are compared by magnitude."""
        lim = cls.ROW_DAMAGE_LIMITS

        def over(values, bound, magnitude=False):
            return any(v is not None and (abs(v) if magnitude else v) > bound for v in values)

        def outside(values, bounds):
            return any(v is not None and not bounds[0] <= v <= bounds[1] for v in values)

        return (over(volts_mv, lim['volts_mv']) or over(capacitor_mv, lim['capacitor_mv'])
                or over(cells_mv, lim['cell_mv']) or over(socs, lim['soc'])
                or over(amps, lim['amps'], magnitude=True) or over(precharge, lim['precharge'])
                or over(duty, lim['duty']) or over(rpm, lim['rpm']) or outside(pack_temps, lim['pack_temp'])
                or outside(temps, lim['temp']) or over(kohm, lim['kohm']) or over(cell_numbers, lim['cell_number']))

    @classmethod
    def withhold_damaged_soc_data(cls, structured_data, soc_keys, cell_mv_keys, amps_keys):
        """A "SOC:" text line whose numbers cannot be readings (a SOC over
        110, a cell over 5.0 V or a current over 1,000 A; real lines stay
        within 100%, 4.4 V and 530 A) is a cut or joined line: every value
        parsed from it is withheld. The conditions keep the line's text.
        Values that did not parse as numbers are not tested."""
        def nums(keys):
            return [v for v in (structured_data.get(k) for k in keys)
                    if isinstance(v, (int, float)) and not isinstance(v, bool)]
        if cls.row_values_damaged(socs=nums(soc_keys), cells_mv=nums(cell_mv_keys), amps=nums(amps_keys)):
            cls.withhold_damaged_row(structured_data)

    @classmethod
    def withhold_damaged_row(cls, structured_data, keep=()):
        """Withhold every value of a damaged row (null, listed in
        corrupted_fields), except the keys in keep: those that name the event
        or are constants of the row type, not readings."""
        cls._withhold_payload_fields(structured_data, [k for k, v in structured_data.items()
                                                       if v is not None and k not in keep])

    # Pack temperatures of -126 C and 127 C on classic BMS rows are not
    # readings: on every such row the same row's BMS board temperature reads
    # 20-40 C, and no nearby row of the file reads a pack temperature within
    # 10 C of them (no run of real values leads there). They are the only
    # pack temperatures outside -40..69 C on Discharge level rows.
    LEGACY_BMS_PACK_TEMP_NOT_READ = frozenset([-126, 127])

    @classmethod
    def legacy_bms_pack_temp(cls, value):
        """A classic BMS pack temperature, or None for the -126 / 127 C
        values that are not readings."""
        return None if value in cls.LEGACY_BMS_PACK_TEMP_NOT_READ else value

    @classmethod
    def bms_discharge_level(cls, x):
        bike_states = {
            0x01: 'Bike On',
            0x02: 'Charge',
            0x03: 'Idle'
        }

        # A field a short (damaged) record does not hold is None.
        fit = BinaryTools.unpack_fit
        low_mv, high_mv = fit('uint16', x, 0x0), fit('uint16', x, 0x02)
        pack_mv = BinaryTools.not_fill(fit('uint32', x, 0x0b), 0xffffffff)
        mode_code = fit('uint8', x, 0x0f)
        structured_data = {
            'amp_hours': none_if_any_none(lambda v: trunc(v / 1000000.0), fit('uint32', x, 0x06)),
            'state_of_charge_percent': fit('uint8', x, 0x0a),
            # The int32 is microamps; the part below one amp is a real
            # measurement (it spreads like one, and agrees with the main
            # board's current better than the whole amps do), so it is kept,
            # to 0.001 A.
            'current_amps': none_if_any_none(lambda v: round(v / 1000000.0, 3), fit('int32', x, 0x10)),
            'voltage_low_cell_volts': none_if_any_none(lambda v: v / 1000.0, low_mv),
            'voltage_unloaded_cell_volts': none_if_any_none(lambda v: v / 1000.0, fit('uint16', x, 0x14)),
            'voltage_high_cell_volts': none_if_any_none(lambda v: v / 1000.0, high_mv),
            'voltage_balance_mv': none_if_any_none(lambda h, l: h - l, high_mv, low_mv),
            # Pack and BMS board temperatures are signed bytes: below freezing
            # they read 255..242 C as uint8. The negative pack values match the
            # MBB's own (signed) pack temperatures on the same bike at the same
            # time. analysis/legacy_mbb_disarmed_current.md.
            'pack_temp_celsius': cls.legacy_bms_pack_temp(fit('int8', x, 0x04)),
            'bms_temp_celsius': fit('int8', x, 0x05),
            'pack_voltage_volts': none_if_any_none(lambda v: v / 1000.0, pack_mv),
            'pack_voltage_mv': pack_mv,  # For backward compatibility
            'mode': None if mode_code is None else bike_states.get(mode_code)
        }
        # A damaged record: every value is withheld (null, listed in corrupted_fields)
        if cls.discharge_level_damaged(x):
            cls._withhold_payload_fields(structured_data, [k for k, v in structured_data.items() if v is not None])
        # A pack under 1 V next to cells of 2.0 V or more: the cells are the
        # battery's own, so the pack cannot read that low, and the value was
        # not written. The pack becomes null; the cells stay. (No real row
        # reads a pack between 1 and 20 V next to such cells.)
        elif (pack_mv is not None and pack_mv < cls.DISCHARGE_LEVEL_PACK_UNWRITTEN_MV
              and low_mv is not None and high_mv is not None and min(low_mv, high_mv) >= cls.DISCHARGE_LEVEL_REAL_CELL_MV):
            structured_data['pack_voltage_volts'] = structured_data['pack_voltage_mv'] = None

        # Generate legacy conditions string for backward compatibility
        sd = structured_data
        legacy_conditions = (
            '{AH} AH, SOC:{SOC}%, I:{I}A, L:{L}V, l:{l}V, H:{H}V, B:{B}mV, '
            'PT:{PT}C, BT:{BT}C, PV:{PV}V, M:{M}').format(
                AH=text_or_na(sd['amp_hours'], '03.0f'),
                SOC=text_or_na(sd['state_of_charge_percent'], '3d'),
                I=text_or_na(sd['current_amps'], '3.0f'),
                L=text_or_na(sd['voltage_low_cell_volts'], '4.2f'),
                l=text_or_na(sd['voltage_unloaded_cell_volts'], '4.2f'),
                H=text_or_na(sd['voltage_high_cell_volts'], '4.2f'),
                B=text_or_na(sd['voltage_balance_mv'], '03d'),
                PT=text_or_na(sd['pack_temp_celsius'], '03d'),
                BT=text_or_na(sd['bms_temp_celsius'], '03d'),
                PV=text_or_na(sd['pack_voltage_volts'], '6.1f'),
                M=sd['mode']
            )

        return {
            'event': 'Discharge level',
            'structured_data': structured_data,  # NEW: Direct structured data
            'conditions': legacy_conditions  # LEGACY: For backward compatibility
        }

    @classmethod
    def bms_storage_stats(cls, x):
        """Type 0x0F: BMS long-term-storage (LTSM) stats record, 10 bytes.

        Written roughly every 12 hours while the pack sits in long-term
        storage mode, directly after the firmware's own "LTSM stats: ...
        Num bal res active: N" debug string and directly before a type 0x3
        discharge-level record. Full-dataset evidence:
        analysis/type_0xF_decode.md.

        Decodes only what was confirmed across the whole population:
        - byte 2: balance resistors active, equal to the preceding LTSM
          string's "Num bal res active" value in every testable record
        - bytes 3-4 / 5-6: low / high cell voltage (mV), identical to the
          paired 0x3 record's own low/high cell fields in every testable
          record
        - bytes 7-8: uint16 high minus low (mV), always exactly H - L
        - byte 9: BMS temperature (degrees C, signed byte), identical to
          the paired 0x3 record's BMS temperature byte
        Bytes 0 and 1 (each always 1-28, never equal to each other) are
        not identified and stay in raw_hex with the rest of the payload.
        Any other length falls back to unhandled_entry_format().
        """
        if len(x) != cls.BMS_STORAGE_STATS_LENGTH:
            return cls.unhandled_entry_format(0x0f, x)

        low_mv = BinaryTools.unpack('uint16', x, 0x03)
        high_mv = BinaryTools.unpack('uint16', x, 0x05)
        structured_data = {
            'balance_resistors_active': BinaryTools.unpack('uint8', x, 0x02),
            'voltage_low_cell_volts': low_mv / 1000.0,
            'voltage_high_cell_volts': high_mv / 1000.0,
            'voltage_balance_mv': BinaryTools.unpack('uint16', x, 0x07),
            # signed, like the BMS temperature byte of the paired 0x3 record
            'bms_temp_celsius': BinaryTools.unpack('int8', x, 0x09),
            'raw_hex': bytes(x).hex(),
        }
        return {
            'event': 'BMS Long Term Storage Stats',
            'conditions': 'Bal res active: {R}, L:{L:4.3f}V, H:{H:4.3f}V, B:{B:03d}mV, BT:{BT:03d}C'.format(
                R=structured_data['balance_resistors_active'],
                L=structured_data['voltage_low_cell_volts'],
                H=structured_data['voltage_high_cell_volts'],
                B=structured_data['voltage_balance_mv'],
                BT=structured_data['bms_temp_celsius']),
            'structured_data': structured_data
        }

    @classmethod
    def bms_charge_event_fields(cls, x):
        # A field a short (damaged) record does not hold is None.
        fit = BinaryTools.unpack_fit
        low_mv, high_mv = fit('uint16', x, 0x00), fit('uint16', x, 0x02)
        return {
            'AH': none_if_any_none(lambda v: trunc(v / 1000000.0), fit('uint32', x, 0x06)),
            'B': none_if_any_none(lambda h, l: h - l, high_mv, low_mv),
            'L': none_if_any_none(lambda v: v / 1000.0, low_mv),  # Convert to volts
            'H': none_if_any_none(lambda v: v / 1000.0, high_mv),  # Convert to volts
            # Signed bytes, as in the Discharge level record: below freezing
            # they read 255..241 C as uint8.
            'PT': cls.legacy_bms_pack_temp(fit('int8', x, 0x04)),
            'BT': fit('int8', x, 0x05),
            'SOC': fit('uint8', x, 0x0a),
            'PV': none_if_any_none(lambda v: v / 1000.0, BinaryTools.not_fill(fit('uint32', x, 0x0b), 0xffffffff))  # Convert to volts
        }

    @classmethod
    def bms_charge_event_damaged(cls, fields):
        """True when a Charged To Full / Discharged To Low record holds a
        value past the damaged-row bounds (ROW_DAMAGE_LIMITS): a cell over
        5.0 V, a pack over 135 V, SOC over 110 or a pack temperature outside
        -50..90 C. Real rows of these types stay within 4.6 V, 119 V, 100%
        and -14..64 C."""
        f = fields
        return cls.row_values_damaged(
            volts_mv=[None if f['PV'] is None else f['PV'] * 1000],
            cells_mv=[None if v is None else v * 1000 for v in (f['L'], f['H'])],
            socs=[f['SOC']], pack_temps=[f['PT']], temps=[f['BT']])

    @classmethod
    def bms_charge_event_withhold(cls, structured_data, fields):
        """For a damaged Charged To Full / Discharged To Low record: every
        value withheld (event_type stays), and the fields the conditions
        text is built from emptied. Returns the fields to build it from."""
        if not cls.bms_charge_event_damaged(fields):
            return fields
        cls.withhold_damaged_row(structured_data, keep=('event_type',))
        return dict.fromkeys(fields)

    @staticmethod
    def bms_charge_event_conditions(fields, soc_spec):
        """Conditions text of Charged To Full / Discharged To Low."""
        f = fields
        return ('{AH} AH, SOC:{SOC}%,         L:{L}V,         H:{H}V, B:{B}mV, '
                'PT:{PT}C, BT:{BT}C, PV:{PV}V').format(
            AH=text_or_na(f['AH'], '03.0f'), SOC=text_or_na(f['SOC'], soc_spec),
            L=text_or_na(f['L'], '4.2f'), H=text_or_na(f['H'], '4.2f'), B=text_or_na(f['B'], '03d'),
            PT=text_or_na(f['PT'], '03d'), BT=text_or_na(f['BT'], '03d'), PV=text_or_na(f['PV'], '6.1f'))

    @classmethod
    def bms_charge_full(cls, x):
        # Extract raw binary data once into structured format
        fields = cls.bms_charge_event_fields(x)

        # Build structured data dictionary with descriptive names
        structured_data = {
            'amp_hours': fields['AH'],
            'state_of_charge_percent': fields['SOC'],
            'voltage_low_cell_volts': fields['L'],
            'voltage_high_cell_volts': fields['H'],
            'voltage_balance_mv': fields['B'],
            'pack_temp_celsius': fields['PT'],
            'bms_temp_celsius': fields['BT'],
            'pack_voltage_volts': fields['PV'],
            'event_type': 'charge_complete'
        }

        # Generate legacy conditions string for backward compatibility
        fields = cls.bms_charge_event_withhold(structured_data, fields)
        legacy_conditions = cls.bms_charge_event_conditions(fields, '').replace('SOC:', 'SOC: ', 1)

        return {
            'event': 'Charged To Full',
            'structured_data': structured_data,  # NEW: Direct structured data
            'conditions': legacy_conditions  # LEGACY: For backward compatibility
        }

    @classmethod
    def bms_discharge_low(cls, x):
        # Extract raw binary data once into structured format
        fields = cls.bms_charge_event_fields(x)

        # Build structured data dictionary with descriptive names
        structured_data = {
            'amp_hours': fields['AH'],
            'state_of_charge_percent': fields['SOC'],
            'voltage_low_cell_volts': fields['L'],
            'voltage_high_cell_volts': fields['H'],
            'voltage_balance_mv': fields['B'],
            'pack_temp_celsius': fields['PT'],
            'bms_temp_celsius': fields['BT'],
            'pack_voltage_volts': fields['PV'],
            'event_type': 'discharge_low'
        }

        # Generate legacy conditions string for backward compatibility
        fields = cls.bms_charge_event_withhold(structured_data, fields)
        legacy_conditions = cls.bms_charge_event_conditions(fields, '3d')

        return {
            'event': 'Discharged To Low',
            'structured_data': structured_data,  # NEW: Direct structured data
            'conditions': legacy_conditions  # LEGACY: For backward compatibility
        }

    @classmethod
    def bms_system_state(cls, x):
        return {
            'event': 'System Turned ' + convert_bit_to_on_off(BinaryTools.unpack('bool', x, 0x0))
        }

    @classmethod
    def bms_soc_adj_voltage(cls, x):
        # Extract binary data once
        fit = BinaryTools.unpack_fit
        old_uah = fit('uint32', x, 0x00)
        old_soc = fit('uint8', x, 0x04)
        new_uah = fit('uint32', x, 0x05)
        new_soc = fit('uint8', x, 0x09)
        low_cell_mv = fit('uint16', x, 0x0a)

        # Build structured data
        structured_data = {
            'old_capacity_microamp_hours': old_uah,
            'old_state_of_charge_percent': old_soc,
            'new_capacity_microamp_hours': new_uah,
            'new_state_of_charge_percent': new_soc,
            'low_cell_voltage_millivolts': low_cell_mv,
            'capacity_change_microamp_hours': none_if_any_none(lambda n, o: n - o, new_uah, old_uah),
            'soc_change_percent': none_if_any_none(lambda n, o: n - o, new_soc, old_soc)
        }
        # A damaged record (the low cell over 5.0 V or a SOC over 110; real
        # rows stay within 4.2 V and 100%): every value is withheld.
        if cls.row_values_damaged(cells_mv=[low_cell_mv], socs=[old_soc, new_soc]):
            cls.withhold_damaged_row(structured_data)
            old_uah = old_soc = new_uah = new_soc = low_cell_mv = None

        # Generate legacy conditions string for backward compatibility
        legacy_conditions = ('old:   {old}uAH (soc:{old_soc}%), '
                           'new:   {new}uAH (soc:{new_soc}%), '
                           'low cell: {low} mV').format(
                              old=text_or_na(old_uah), old_soc=text_or_na(old_soc),
                              new=text_or_na(new_uah), new_soc=text_or_na(new_soc),
                              low=text_or_na(low_cell_mv))

        return {
            'event': 'SOC adjusted for voltage',
            'structured_data': structured_data,
            'conditions': legacy_conditions
        }

    @classmethod
    def bms_curr_sens_zero(cls, x):
        # Extract binary data once
        fit = BinaryTools.unpack_fit
        old_mv = fit('uint16', x, 0x00)
        new_mv = fit('uint16', x, 0x02)
        # Signed 16-bit: bytes 4-5 are its low and high byte (-11 read as one
        # unsigned byte showed 245). The high byte is usually 0xFF when the
        # low byte's top bit is set, but not always: some BMS builds write
        # 0x00 there with the low byte at 0x80 or above, and those rows read
        # 128 to 255, which fit the rows around them as real values.
        corrfact = fit('int16', x, 0x04)

        # Build structured data
        structured_data = {
            'old_value_millivolts': old_mv,
            'new_value_millivolts': new_mv,
            'correction_factor': corrfact,
            'old_value_volts': none_if_any_none(lambda v: v / 1000.0, old_mv),
            'new_value_volts': none_if_any_none(lambda v: v / 1000.0, new_mv),
            'adjustment_millivolts': none_if_any_none(lambda n, o: n - o, new_mv, old_mv)
        }

        # Generate legacy conditions string for backward compatibility
        legacy_conditions = 'old: {old}mV, new: {new}mV, corrfact: {corrfact}'.format(
            old=text_or_na(old_mv), new=text_or_na(new_mv), corrfact=text_or_na(corrfact)
        )

        return {
            'event': 'Current Sensor Zeroed',
            'structured_data': structured_data,
            'conditions': legacy_conditions
        }

    @classmethod
    def bms_state(cls, x):
        entering_hibernate = BinaryTools.unpack('bool', x, 0x0)
        return {
            'event': ('Entering' if entering_hibernate else 'Exiting') + ' Hibernate'
        }

    @classmethod
    def bms_isolation_fault(cls, x):
        # Extract binary data once
        resistance_ohms = BinaryTools.unpack('uint32', x, 0x00)
        cell_number = BinaryTools.unpack('uint8', x, 0x04)

        # Build structured data
        structured_data = {
            'resistance_ohms': resistance_ohms,
            'cell_number': cell_number,
            'resistance_kiloohms': resistance_ohms / 1000.0,
            'resistance_megaohms': resistance_ohms / 1000000.0,
            'is_low_resistance': resistance_ohms < 1000000,  # Less than 1 megaohm is concerning
            'fault_severity': 'critical' if resistance_ohms < 100000 else 'warning' if resistance_ohms < 1000000 else 'info'
        }

        # Generate legacy conditions string for backward compatibility
        legacy_conditions = '{ohms} ohms to cell {cell}'.format(
            ohms=resistance_ohms, cell=cell_number
        )

        return {
            'event': 'Chassis Isolation Fault',
            'structured_data': structured_data,
            'conditions': legacy_conditions
        }

    @classmethod
    def mbb_throttle_enable_wire_disable(cls, x):
        """Type 0x10 in MBB files only: "BMS Throt En Wire Disable  vpack =
        %lumV, thr_en = %lumV", 8 bytes: uint32 LE vpack mV, uint32 LE
        thr_en mV. Classic MBB firmware's own name for this type id, a
        namespace collision with the BMS-side 0x10 (bms_state, "Entering"/
        "Exiting Hibernate") - the two decoders differ, and which one runs
        depends on the file's own log_type, resolved in _entry_parsers().
        See analysis/mbb_dispatch_fix.md."""
        if len(x) != 8:
            return cls.unhandled_entry_format(0x10, x)
        vpack_volt = convert_mv_to_v(BinaryTools.unpack('uint32', x, 0x00))
        thr_en_volt = convert_mv_to_v(BinaryTools.unpack('uint32', x, 0x04))
        return {
            'event': 'BMS Throt En Wire Disable',
            'structured_data': {
                'vpack_voltage_volts': vpack_volt,
                'thr_en_voltage_volts': thr_en_volt,
            },
            'conditions': 'vpack: {v:.3f}V, thr_en: {t:.3f}V'.format(v=vpack_volt, t=thr_en_volt),
        }

    @classmethod
    def mbb_throttle_enable_wire_reenable(cls, x):
        """Type 0x11 in MBB files only: "BMS Throt Wire Re-enable   vpack =
        %lumV, thr_en = %lumV", same 8-byte layout as
        mbb_throttle_enable_wire_disable(). Namespace collision with the
        BMS-side 0x11 (bms_isolation_fault, "Chassis Isolation Fault");
        routed by log_type in _entry_parsers(). See
        analysis/mbb_dispatch_fix.md."""
        if len(x) != 8:
            return cls.unhandled_entry_format(0x11, x)
        vpack_volt = convert_mv_to_v(BinaryTools.unpack('uint32', x, 0x00))
        thr_en_volt = convert_mv_to_v(BinaryTools.unpack('uint32', x, 0x04))
        return {
            'event': 'BMS Throt Wire Re-enable',
            'structured_data': {
                'vpack_voltage_volts': vpack_volt,
                'thr_en_voltage_volts': thr_en_volt,
            },
            'conditions': 'vpack: {v:.3f}V, thr_en: {t:.3f}V'.format(v=vpack_volt, t=thr_en_volt),
        }

    # The BMS's own 0xfb record ('BMS\0' where the MBB's has 'MBB\0') is the
    # first entry of every Gen3 BMS file, the one the file header is read
    # from. As an entry it shows the same fields fst_bms_header_fields()
    # reads, plus the board part number (NN-NNNNN-NN, 16 bytes at header
    # offset 0x28, one byte off with the same shift as the other fields).
    BMS_SYSTEM_INFORMATION_KEYS = (
        ('Module model', 'module_model'), ('BMS serial number', 'bms_serial_number'),
        ('BCBM id', 'bcbm_id'), ('Firmware part', 'firmware_part'),
        ('Firmware rev.', 'firmware_rev'), ('Firmware build', 'firmware_build'))
    BMS_PART_NUMBER_OFFSET = 0x28
    BMS_PART_NUMBER_RE = re.compile(r'\d\d-\d{5}-\d\d')

    @classmethod
    def bms_system_information(cls, x):
        """Type 0xfb written by a Gen3 BMS, decoded with the header's own
        field reader; None when the payload is not a BMS record or its field
        shift cannot be confirmed (fst_bms_header_shift)."""
        header = b'\xb2\x00\xfb\x00\x00\x00\x00' + bytes(x)    # payload offset + 7 = header offset
        if cls.fst_device_name(header) != 'BMS':
            return None
        shift = cls.fst_bms_header_shift(header)
        fields = dict(cls.fst_bms_header_fields(header))
        if shift is None or not fields:
            return None
        structured_data = {}
        names = dict(cls.BMS_SYSTEM_INFORMATION_KEYS)
        if 'Module model' in fields:
            structured_data['module_model'] = fields.pop('Module model')
        chunk = header[cls.BMS_PART_NUMBER_OFFSET + shift:cls.BMS_PART_NUMBER_OFFSET + shift + 16]
        if b'\x00' in chunk:
            text = chunk.split(b'\x00')[0].decode('ascii', 'replace')
            if cls.BMS_PART_NUMBER_RE.fullmatch(text):
                structured_data['board_part'] = text
        for key, value in fields.items():
            structured_data[names[key]] = value
        labels = (('module_model', 'Module'), ('board_part', 'Part'), ('bms_serial_number', 'Serial'),
                  ('bcbm_id', 'BCBM id'), ('firmware_part', 'Firmware part'), ('firmware_rev', 'Firmware rev.'))
        conditions = ', '.join(f'{label}: {structured_data[k]}' for k, label in labels if k in structured_data)
        return {
            'event': 'BMS System Information',
            'structured_data': structured_data,
            'conditions': conditions,
        }

    # Model codes the bikes write. Most are upper-case letters and digits;
    # the regional variants carry an underscore.
    KNOWN_MODELS = frozenset(['SR', 'SS', 'FX', 'FXS', 'FXE', 'FXP', 'DS', 'DSR', 'DSRBF', 'XU', 'NONE',
                              'S11', 'DS11', 'FXS11', 'FXE11', 'SRF', 'SRS', 'DSRX',
                              'S_A1', 'DS_A1', 'SR_A2', 'DSR_A2', 'S_AUS', 'DS_AUS'])
    MODEL_CODE_RE = re.compile(r'[A-Z0-9_]+')
    FIRMWARE_VERSION_RE = re.compile(r'[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*')
    # The firmware's own not-set value for a board serial. Fields narrower
    # than it hold its start (a pack serial field reads UNINITIA), so any
    # prefix of at least UNSET_SERIAL_MIN_PREFIX characters is that value too.
    UNSET_SERIALS = frozenset(['UNINITIALIZED'])
    UNSET_SERIAL_MIN_PREFIX = 6

    @classmethod
    def is_unset_serial(cls, value):
        """True for the firmware's not-set serial value, or a prefix of it
        at least UNSET_SERIAL_MIN_PREFIX characters long."""
        if not isinstance(value, str):
            return False
        value = value.strip('\x00 ')
        return len(value) >= cls.UNSET_SERIAL_MIN_PREFIX and any(u.startswith(value) for u in cls.UNSET_SERIALS)

    @classmethod
    def model_text(cls, value):
        """A model field as read, or 'Unknown' unless it is a known model
        code or upper-case letters, digits and underscores only (log text
        fragments and binary bytes from a damaged header are not a model)."""
        if isinstance(value, str) and (value in cls.KNOWN_MODELS or cls.MODEL_CODE_RE.fullmatch(value)):
            return value
        return 'Unknown'

    @classmethod
    def firmware_version_text(cls, value):
        """A firmware version field as read ('40-08198'), or 'Unknown'
        unless it is letters and digits in dash-separated groups."""
        if isinstance(value, str) and value.isascii() and cls.FIRMWARE_VERSION_RE.fullmatch(value):
            return value
        return 'Unknown'

    @classmethod
    def mbb_system_information(cls, x):
        """Type 0xfb "System Information". LOG_STRUCTURE.md documents this
        as an identifier, VIN, serial numbers and firmware version, once
        per log session, decoded here as a regular entry-stream payload
        rather than a fixed file offset - the same data
        fix/gen3-header-decode already reads via `get_version_and_header()`
        for files where its own two candidate offsets validate, now
        reachable through the entry stream instead. See
        analysis/type_0xfb_decode.md.

        Written by both MBB and BMS firmware under this same type id
        with genuinely different payloads, confirmed against the real
        file set rather than assumed from the field names: MBB's copy
        carries the vehicle VIN behind a 4-byte 'MBB\\0' self-identifier;
        BMS's carries no VIN anywhere in the payload, a 'BMS\\0'
        identifier instead, and its own board serial/firmware part
        number in different field positions. Only the MBB shape is
        decoded here. Gated on the payload's own identifier bytes, not
        the file's log_type, so a genuinely-MBB 0xfb entry inside an
        Unknown Type file still decodes without a separate file-level
        check; a 'BMS\\0'-identified or unrecognized payload falls back
        to the existing raw-hex report unchanged, matching
        _entry_parsers()'s file-type-aware convention for 0x10/0x11
        without needing log_type threaded in here too, since this entry
        identifies its own writer directly.

        Field offsets shift by one byte together (0 or +1, mirroring
        fix/gen3-header-decode's own 0x29/0x2A search) depending on
        firmware variant. A separate hash-style 'Firmware build' field
        fix/gen3-header-decode also reads is deliberately not decoded
        here: confirmed on 7 real files, its position drifts relative to
        a preceding variable-length field whenever that field's raw
        bytes need escape-byte unstuffing - a narrow, real gap, not
        implemented rather than guessed at.
        """
        shift = None
        for candidate_shift in (0, 1):
            offset = 6 + candidate_shift
            if bytes(x[offset:offset + 4]) == b'MBB\x00':
                shift = candidate_shift
                break
        if shift is None:
            return cls.bms_system_information(x) or cls.unhandled_entry_format(0xfb, x)

        try:
            vin_candidate = BinaryTools.unpack_str(x, 34 + shift, count=vin_length)
        except Exception:
            return cls.unhandled_entry_format(0xfb, x)
        if not is_valid_vin_checksum(vin_candidate):
            return cls.unhandled_entry_format(0xfb, x)
        vin = vin_candidate.upper()

        structured_data = {'vin': vin}

        try:
            model = BinaryTools.unpack_str(x, 18 + shift, count=16)
            structured_data['model'] = cls.model_text(model) if model and BinaryTools.is_printable(model) else 'Unknown'
        except Exception:
            structured_data['model'] = 'Unknown'

        try:
            serial = BinaryTools.unpack_str(x, 53 + shift, count=16)
            structured_data['serial_number'] = serial if serial and BinaryTools.is_printable(serial) else 'Unknown'
            if cls.is_unset_serial(serial):
                structured_data['serial_number'] = None   # the firmware's not-set value
        except Exception:
            structured_data['serial_number'] = 'Unknown'

        try:
            fw_version = BinaryTools.unpack_str(x, 85 + shift, count=16)
            structured_data['firmware_version'] = cls.firmware_version_text(fw_version) if fw_version and BinaryTools.is_printable(fw_version) else 'Unknown'
        except Exception:
            structured_data['firmware_version'] = 'Unknown'

        try:
            structured_data['board_rev'] = BinaryTools.unpack('uint8', x, 94 + shift)
        except Exception:
            structured_data['board_rev'] = 'Unknown'

        try:
            structured_data['firmware_rev'] = BinaryTools.unpack('uint8', x, 96 + shift)
        except Exception:
            structured_data['firmware_rev'] = 'Unknown'

        conditions = 'VIN: {vin}, Serial: {serial}, Firmware: {fw}'.format(
            vin=vin, serial=text_or_na(structured_data['serial_number']), fw=structured_data['firmware_version'])

        return {
            'event': 'System Information',
            'structured_data': structured_data,
            'conditions': conditions,
        }

    @classmethod
    def bms_reflash(cls, x):
        # Extract binary data once
        revision = BinaryTools.unpack('uint8', x, 0x00)
        build_str = BinaryTools.unpack_str(x, 0x01, 20)

        # Build structured data
        structured_data = {
            'revision': revision,
            'build_string': build_str,
            'revision_hex': f'0x{revision:02X}',
            'is_printable_build': all(c.isprintable() for c in build_str),
            'build_length': len(build_str.rstrip('\x00'))
        }

        # Generate legacy conditions string for backward compatibility
        legacy_conditions = 'Revision {rev}, Built {build}'.format(
            rev=revision, build=build_str
        )

        return {
            'event': 'BMS Reflash',
            'structured_data': structured_data,
            'conditions': legacy_conditions
        }

    @classmethod
    def bms_change_can_id(cls, x):
        return {
            'event': 'Changed CAN Node ID',
            'conditions': 'old: {old:02d}, new: {new:02d}'.format(
                old=BinaryTools.unpack('uint8', x, 0x00),
                new=BinaryTools.unpack('uint8', x, 0x01))
        }

    @classmethod
    def bms_contactor_state(cls, x):
        # Extract raw binary data once into structured format
        # A field a short (damaged) record does not hold is None. The state
        # byte itself names the event, so a record without it keeps the old
        # reading of the padding (Opened); it is not a value.
        fit = BinaryTools.unpack_fit
        is_closed = BinaryTools.unpack('bool', x, 0x0)
        pack_voltage = fit('uint32', x, 0x01)
        switched_voltage = fit('uint32', x, 0x05)
        discharge_current = fit('int32', x, 0x09)

        # Convert to display units
        pack_voltage_v = none_if_any_none(lambda v: v / 1000.0, pack_voltage)
        switched_voltage_v = none_if_any_none(lambda v: v / 1000.0, switched_voltage)
        discharge_current_a = none_if_any_none(lambda v: v / 1000.0, discharge_current)
        precharge_percent = none_if_any_none(convert_ratio_to_percent, switched_voltage, pack_voltage)
        damaged = cls.row_values_damaged(volts_mv=(pack_voltage, switched_voltage), amps=(discharge_current_a,),
                                         precharge=(precharge_percent,))
        # The pack voltage of the battery's own cells cannot be 0 V: a 0 there
        # was not written. With the switched voltage also 0 that is unwritten
        # too, and so is a current of 0 when all three are 0. A current next
        # to a real pack voltage is kept.
        if pack_voltage == 0:
            pack_voltage = pack_voltage_v = precharge_percent = None
            if switched_voltage == 0:
                switched_voltage = switched_voltage_v = None
                if discharge_current == 0:
                    discharge_current = discharge_current_a = None

        # Build structured data dictionary
        structured_data = {
            'contactor_state': 'closed' if is_closed else 'opened',
            'pack_voltage_volts': pack_voltage_v,
            'switched_voltage_volts': switched_voltage_v,
            'precharge_percent': precharge_percent,
            'discharge_current_amps': discharge_current_a,
            'pack_voltage_mv': pack_voltage,
            'switched_voltage_mv': switched_voltage,
            'discharge_current_ma': discharge_current
        }
        # A damaged record (ROW_DAMAGE_LIMITS): every value is withheld; the
        # state byte names the event and stays.
        if damaged:
            cls.withhold_damaged_row(structured_data, keep=('contactor_state',))
        sd = structured_data

        # Generate legacy conditions string for backward compatibility
        legacy_conditions = (
            'Pack V: {pv}V, '
            'Switched V: {sv}V, '
            'Prechg Pct: {pc}%, '
            'Dischg Cur: {dc}A').format(
                pv=text_or_na(sd['pack_voltage_volts'], '6.1f'),
                sv=text_or_na(sd['switched_voltage_volts'], '6.1f'),
                pc=text_or_na(sd['precharge_percent'], '2.0f'),
                dc=text_or_na(sd['discharge_current_amps'], '4.0f'))

        return {
            'event': 'Contactor was ' + ('Closed' if is_closed else 'Opened'),
            'structured_data': structured_data,  # NEW: Direct structured data
            'conditions': legacy_conditions  # LEGACY: For backward compatibility
        }

    @classmethod
    def bms_discharge_cut(cls, x):
        # Extract binary data once
        cut_byte = BinaryTools.unpack_fit('uint8', x, 0x00)
        cut_pct = none_if_any_none(lambda v: round((v / 255) * 100), cut_byte)  # JS parser formula

        # Build structured data
        structured_data = {
            'cutback_percent': cut_pct,
            'cutback_raw_value': cut_byte,
            'cutback_ratio': none_if_any_none(lambda v: v / 255.0, cut_byte)
        }

        # Generate legacy conditions string for backward compatibility
        legacy_conditions = '{cut}%'.format(cut=text_or_na(cut_pct, '2d'))

        return {
            'event': 'Discharge Cutback',
            'structured_data': structured_data,
            'conditions': legacy_conditions
        }

    @classmethod
    def bms_contactor_drive(cls, x):
        # Extract binary data once
        fit = BinaryTools.unpack_fit
        pack_voltage_raw = fit('uint32', x, 0x01)
        switched_voltage_raw = fit('uint32', x, 0x05)
        duty_cycle = fit('uint8', x, 0x09)
        damaged = cls.row_values_damaged(volts_mv=(pack_voltage_raw, switched_voltage_raw), duty=(duty_cycle,))

        # Convert millivolts to volts for display
        pack_voltage_v = none_if_any_none(lambda v: v / 1000.0, pack_voltage_raw)
        switched_voltage_v = none_if_any_none(lambda v: v / 1000.0, switched_voltage_raw)
        # As in Contactor was Closed / Opened: the pack voltage of the
        # battery's own cells cannot be 0 V, so a 0 there was not written.
        # With the switched voltage also 0 that is unwritten too, and so is a
        # duty cycle of 0 when all three are 0. A switched voltage or a duty
        # cycle next to a 0 V pack is kept. (A damaged record is withheld whole
        # below instead.)
        if pack_voltage_raw == 0 and not damaged:
            pack_voltage_raw = pack_voltage_v = None
            if switched_voltage_raw == 0:
                switched_voltage_raw = switched_voltage_v = None
                if duty_cycle == 0:
                    duty_cycle = None

        # Build structured data
        structured_data = {
            'pack_voltage_volts': pack_voltage_v,
            'switched_voltage_volts': switched_voltage_v,
            'duty_cycle_percent': duty_cycle,
            'pack_voltage_millivolts': pack_voltage_raw,
            'switched_voltage_millivolts': switched_voltage_raw,
            'voltage_difference_volts': none_if_any_none(lambda a, b: abs(a - b), pack_voltage_v, switched_voltage_v)
        }
        # A damaged record (ROW_DAMAGE_LIMITS): every value is withheld
        if damaged:
            cls.withhold_damaged_row(structured_data)
        sd = structured_data

        # Generate legacy conditions string for backward compatibility
        legacy_conditions = 'Pack V: {pv}V, Switched V: {sv}V, Duty Cycle: {dc}%'.format(
            pv=text_or_na(sd['pack_voltage_volts'], '6.1f'),
            sv=text_or_na(sd['switched_voltage_volts'], '6.1f'),
            dc=text_or_na(sd['duty_cycle_percent'])
        )

        return {
            'event': 'Contactor drive turned on',
            'structured_data': structured_data,
            'conditions': legacy_conditions
        }

    # --- Gen3 (FST) 0xFD text entries. Their payload starts with the 6-byte FST
    # prefix (sub-second us, sequence, marker); debug_message() reads the whole
    # payload as a string, so the event text of every Gen3 text entry is the
    # prefix bytes, not the message (analysis/bms_fields_and_text_events.md).
    # That text is left exactly as it was. The real message is payload[6:], with
    # the page-boundary artifact 00 f0 ff 00 removed where it interrupts a word.
    # gen3_text_event() parses the message into structured_data only, and only
    # for complete, recognised lines; damaged lines (text truncated or
    # overwritten by the page marker) are left unparsed.
    GEN3_TEXT_ARTIFACT = b'\x00\xf0\xff\x00'
    GEN3_FAULT_CODES = frozenset([
        '12V_BATT_COLD',
        '12V_BATT_LOW',
        '12V_COMBINED_LVC',
        '12V_COMBINED_LVW',
        '12V_HEATER_DISCONNECTED',
        'ALL_CONTACTORS_OPEN',
        'BALANCE_CIRCUIT',
        'BMS_12V_OUT_OF_RANGE',
        'BMS_BATT_TEMP_LOW',
        'BMS_CELL_ANOMALY',
        'BMS_CELL_TOO_LOW_FOR_CHARGE',
        'BMS_CONTACTOR',
        'BMS_CURRENT_SENSOR',
        'BMS_DISCHARGE',
        'BMS_GENERAL',
        'BMS_LOW_VOLTAGE',
        'BMS_RESERVE_VOLTAGE',
        'BMS_STATE',
        'BMS_TEMP_SENSOR',
        'BMS_VOLTAGE_LOW_CRITICAL',
        'CCM_AUTHENTICATION',
        'CHARGER_DASH_CAN',
        'CHARGER_ERROR',
        'CHARGER_FAN',
        'CHARGER_NOT_CONNECTED',
        'CONTROLLER_FAULT',
        'CONTROLLER_WARNING',
        'DC_DC_LOW',
        'FW_UPDATE_FAIL',
        'HEATED_GRIP',
        'HIGH_THROTTLE',
        'HIGH_THROT_NOTIFY',
        'HVIL_OPEN',
        'IMMOBILIZER_DISCONNECTED',
        'IMMOBILIZER_ERROR',
        'INVALID/NO CELL TYPE',
        'INVALID/NO PACK TYPE',
        'ISOLATION',
        'LEFT_BLINKER_BULB_OUT',
        'LOGGING',
        'LOWBEAM_BULB_OUT',
        'LPB+ LOW',
        'MODULE_AWAITING_CONNECTION',
        'MODULE_CHARGE_INELIGIBLE',
        'MODULE_DISABLED',
        'MODULE_ELIGIBILITY_TIMEOUT',
        'MODULE_INELIGIBLE',
        'MSC_CAN',
        'MSC_ERROR',
        'MSC_NOT_ALIVE',
        'PILOT_SIGNAL_INVALID',
        'QUEUE_SEND_FAIL',
        'REGION_INVALID',
        'RIGHT_BLINKER_BULB_OUT',
        'SELF TEST',
        'SELFTEST',
        'SIGNIFICANT_PWR_LIMIT',
        'THROTTLE_MAP',
    ])
    # The states "Entering ZERO_BMS_STATE_..." text can name: the datasheet's
    # bms_state names (Gen2.BMS_STATE_NAMES).
    GEN3_BMS_STATES = frozenset([
        'STARTUP', 'IDLE', 'HIBERNATE', 'STANDBY', 'UNLOCK', 'PRECHARGE',
        'PRECHARGE_COMPLETE', 'OPERATIONAL', 'FAULT', 'IDLE_TIMEOUT',
    ])
    GEN3_STORAGE_MODE_SECONDS = 31536000
    # Numbers a Gen3 text field holds as an unset marker: 0x7fffffff, 0xffffffff.
    GEN3_TEXT_UNSET_VALUES = (0x7fffffff, 0xffffffff)
    GEN3_TEXT_PATTERNS = (
        ('limits', re.compile(r'(Disch|Ch) limits: curr (\d+) cap (\d+) act (\d+) pow (\d+)')),
        ('twelve_volt', re.compile(
            r'(Requesting|Stopping|Starting) 12v charge\.\s+DC-DC (-?\d+)uV, '
            r'Battery (-?\d+)uV, Combined (-?\d+)uV, Ambient (-?\d+)C')),
        ('module', re.compile(r'Registering Mod (\d+) \((\d+)mV, (\d+) brick \)')),
        ('module_short', re.compile(r'Registering Module (\d+) \( (\d+)mV \)')),
        ('fault', re.compile(r'Fault (set|pending|cleared): ([A-Z0-9_/+ ]+?)(?: sets in (\d+) seconds)?')),
        ('state', re.compile(r'Entering ZERO_BMS_STATE_([A-Z_]+)')),
        ('hibernate', re.compile(r'Saving [Ss]tats, [Hh]ibernating for (\d+) sec')),
        ('precharge', re.compile(r'Precharge: (\d+)%')),
    )

    # --- Restoration of page-marker-damaged Gen3 text from a fixed table of known messages.
    # The table (gen3_text_templates.json next to this file) is built offline from messages seen
    # intact in at least two different files (tools/build_gen3_text_templates.py) and shipped with
    # the parser; it is never consulted outside this one file. A damaged line is restored only
    # when exactly one template matches every surviving byte, under exactly one reading of the
    # marker (it overwrote four characters, or it was inserted and nothing was lost), and every lost
    # character falls in fixed text, never inside a variable number. Anything else stays as read.
    GEN3_TEXT_TEMPLATES_FILE = 'gen3_text_templates.json'
    GEN3_TEXT_TEMPLATE_BOARDS = ('BMS', 'MBB')
    # Test and tooling seam: when set, called with each rendered Gen3 text entry (the dict
    # gen3_text_message returns), whether or not it was restored.
    gen3_text_observer = None
    _gen3_text_index_cache = {}
    _gen3_restore_cache = {}

    @classmethod
    def gen3_text_index(cls, templates):
        """Index a list of template dicts (the JSON table's entries) for matching."""
        index = []
        for t in templates:
            toks = []
            for tk in t['t']:
                toks.append(('lit', tk[1]) if tk[0] == 'lit' else ('slot', tk[0], int(tk[1]), int(tk[2])))
            toks = tuple(toks)
            lo = hi = 0
            for tk in toks:
                if tk[0] == 'lit':
                    lo += len(tk[1]); hi += len(tk[1])
                else:
                    lo += tk[2]; hi += tk[3]
            skeleton = ''.join(tk[1] if tk[0] == 'lit' else '#' for tk in toks)
            skeleton = cls._gen3_number_skeleton(skeleton)
            index.append({'id': t['id'], 'tokens': toks, 'lo': lo, 'hi': hi, 'skeleton': skeleton,
                          'kind': 'parameterized' if any(tk[0] == 'slot' for tk in toks) else 'strict'})
        return index

    @staticmethod
    def _gen3_number_skeleton(text):
        """text with every number (a 0x hex value, or a run of digits) and every run of them shown
        as one '#': the shape a damaged line's longest surviving piece must have inside a template's
        own shape for the template to be tried."""
        return re.sub(r'#+', '#', re.sub(r'0x[0-9A-Fa-f]*|\d+', '#', text))

    @classmethod
    def _gen3_text_templates(cls, board):
        """Indexed templates for a board ('BMS' or 'MBB'), or for an unknown board both boards'
        templates together; [] when the table is missing or the board is not Gen3 text capable."""
        key = board if board in cls.GEN3_TEXT_TEMPLATE_BOARDS else (
            'ALL' if board == LogFile.log_type_unknown else None)
        if key is None:
            return []
        if key not in cls._gen3_text_index_cache:
            table = {}
            try:
                path = os.path.join(os.path.dirname(os.path.abspath(__file__)), cls.GEN3_TEXT_TEMPLATES_FILE)
                with open(path, encoding='utf-8') as f:
                    table = json.load(f).get('boards', {})
            except (OSError, ValueError):
                table = {}
            boards = cls.GEN3_TEXT_TEMPLATE_BOARDS if key == 'ALL' else (key,)
            cls._gen3_text_index_cache[key] = cls.gen3_text_index(
                [t for b in boards for t in table.get(b, [])])
        return cls._gen3_text_index_cache[key]

    _GEN3_SLOT_CHARS = {'N': frozenset('0123456789.-'), 'H': frozenset('0123456789abcdefABCDEFx')}

    @classmethod
    def _gen3_template_match(cls, tokens, pattern, want_text=False):
        """Match template tokens against a pattern of known characters and None (unknown). Returns
        the set of flags over all alignments: False = no unknown character falls inside a variable
        slot, True = at least one does. Empty set: no match. With want_text, returns the restored
        string for an alignment with no unknown character in a slot, else None."""
        n = len(pattern)
        tcount = len(tokens)
        memo = {}
        slot_chars = cls._GEN3_SLOT_CHARS

        def go(ti, pos):
            key = (ti, pos)
            if key in memo:
                return memo[key]
            if ti == tcount:
                res = (frozenset((False,)) if pos == n else frozenset()) if not want_text else ('' if pos == n else None)
            else:
                tk = tokens[ti]
                if tk[0] == 'lit':
                    lit = tk[1]
                    end = pos + len(lit)
                    ok = end <= n
                    if ok:
                        for k, ch in enumerate(lit):
                            c = pattern[pos + k]
                            if c is not None and c != ch:
                                ok = False
                                break
                    if not ok:
                        res = frozenset() if not want_text else None
                    else:
                        rest = go(ti + 1, end)
                        res = rest if not want_text else (None if rest is None else lit + rest)
                else:
                    chars = slot_chars[tk[1]]
                    found = set()
                    text = None
                    used = False
                    for k in range(1, tk[3] + 1):
                        if pos + k > n:
                            break
                        c = pattern[pos + k - 1]
                        if c is None:
                            used = True
                            if want_text:
                                break
                        elif c not in chars:
                            break
                        if k >= tk[2]:
                            rest = go(ti + 1, pos + k)
                            if want_text:
                                if rest is not None:
                                    text = ''.join(pattern[pos:pos + k]) + rest
                                    break
                            else:
                                for f in rest:
                                    found.add(f or used)
                    res = text if want_text else frozenset(found)
            memo[key] = res
            return res
        return go(0, 0)

    @classmethod
    def _gen3_restore(cls, segments, board):
        """segments: ('t', text) and ('gap', n) pieces of a marker-damaged line. Returns None, or a
        dict(text, spans, kind, template_id, reading) for a restoration the rule allows."""
        templates = cls._gen3_text_templates(board)
        if not templates:
            return None
        cache_key = (board if board in cls.GEN3_TEXT_TEMPLATE_BOARDS else 'ALL', tuple(segments))
        cache = cls._gen3_restore_cache
        if cache_key in cache:
            return cache[cache_key]
        over, ins = [], []
        lead_gap = bool(segments and segments[0][0] == 'gap' and segments[0][1] < 4)
        terminator_gap = any(kind == 'tgap' for kind, _ in segments)
        inner_gaps = 0
        for idx, (kind, val) in enumerate(segments):
            if kind == 't':
                over.extend(val)
                ins.extend(val)
            else:
                over.extend([None] * val)
                if not (idx == 0 and lead_gap):
                    inner_gaps += 1
        readings = [('overwrite', over)]
        # An inserted marker loses nothing; it cannot sit where the terminator was overwritten, and
        # a lead span (the marker over the start of the message) is always an overwrite.
        if inner_gaps and not lead_gap and not terminator_gap:
            readings.append(('inserted', ins))
        longest = max((v for k, v in segments if k == 't'), default='')
        key = cls._gen3_number_skeleton(longest)
        hits = {}
        for name, pat in readings:
            n = len(pat)
            for i, t in enumerate(templates):
                if not (t['lo'] <= n <= t['hi']):
                    continue
                if len(key) >= 4 and key not in t['skeleton']:
                    continue
                flags = cls._gen3_template_match(t['tokens'], tuple(pat))
                if flags:
                    hits.setdefault(i, []).extend((name, f) for f in flags)
        result = None
        if len(hits) == 1:
            i, flags = next(iter(hits.items()))
            names = {nm for nm, _ in flags}
            if len(names) == 1 and not any(f for _, f in flags):
                name = next(iter(names))
                pat = dict(readings)[name]
                text = cls._gen3_template_match(templates[i]['tokens'], tuple(pat), want_text=True)
                if text is not None:
                    spans, off_src, off_out = [], 0, 0
                    for idx, (kind, val) in enumerate(segments):
                        if kind == 't':
                            off_src += len(val)
                            off_out += len(val)
                        elif name == 'overwrite':
                            spans.append({'offset': off_out, 'length': val, 'text': text[off_out:off_out + val]})
                            off_out += val
                        else:
                            spans.append({'offset': off_out, 'length': 0, 'text': ''})
                    result = {'text': text, 'spans': spans, 'kind': templates[i]['kind'],
                              'template_id': templates[i]['id'], 'reading': name}
        if len(cache) > 20000:
            cache.clear()
        cache[cache_key] = result
        return result

    @classmethod
    def gen3_text_message(cls, x, board=None):
        """The one place that turns a Gen3 (FST) 0xFD payload into text; used by
        both gen3_debug_message() (the visible event) and gen3_text_event()
        (structured numbers) so they cannot drift apart. Only called for
        entries on the FST path (log_version REV3); legacy 0xFD entries never
        reach it. The payload is the 6-byte FST prefix (sub-second us u32,
        sequence, marker) followed by the NUL-terminated message.

        The FST page marker 00 f0 ff 00 overwrites four bytes wherever it
        lands (analysis/gen3_text_fix.md: of 140,431 text entries with the
        marker inside the message, 107,809 equal a known message with four
        bytes replaced and 3,302 an inserted marker; the rest cannot be
        checked), so deleting it would show wrong text. The visible text
        therefore carries the project's corrupted-span tag, "{corrupted: N
        bytes lost}", where each marker was, unless the line can be restored
        from the shipped template table (see gen3_text_templates.json), in which
        case "display_restored" carries "{restored: <text>}" in its place. Bytes
        that are not printable ASCII (damaged tails) are shown as an
        undecoded-hex tag, never guessed at. A newline (0x0a) at the end of the
        message is dropped; one inside the message is kept as a newline
        character (the text and tabular writers show it as " | ").

        board ('BMS', 'MBB', LogFile.log_type_unknown or None) selects the
        template table; None (a direct call) never restores.

        Returns a dict, or None when the payload is not a Gen3 text entry this
        helper can read (too short, plain text with no prefix, or a prefix that
        fails the gate with no marker to explain it; the caller then uses the
        legacy decoder unchanged):
          display       text for the event as read, markers and odd bytes tagged
          parse_text    the message with each marker simply removed (the form
                        gen3_text_event() has always matched against), or None
                        if it holds a non-printable byte
          bytes_lost    bytes the marker(s) destroyed inside the message
          prefix_damaged  True when the marker overlapped the 6-byte prefix
          restored      None, or dict(text, spans, kind, template_id, reading):
                        the restored message, the restored spans (offset, length,
                        text), strict or parameterized, the template id, and the
                        marker reading used
          display_restored  display with each corrupted span replaced by the
                        restored text, or None when not restored
        """
        marker = cls.PAGE_MARKER
        if len(x) <= 6:
            return None
        start = 6
        prefix_damaged = False
        lost = 0
        lead = ''
        segments = []
        gate_failed = BinaryTools.unpack('uint32', x, 0) > cls.FST_SUBSECOND_MAX_US
        if gate_failed and all(0x20 <= b <= 0x7e for b in bytes(x[:4])):
            # log_version REV3 also covers legacy-platform ring-buffer files
            # whose text entries are plain strings with no FST prefix (for
            # example 538SDJ.../538SM... MBB files). Four printable bytes can
            # never be a sub-second value (at least 0x20202020), so this is
            # not a damaged prefix: leave it to the legacy decoder.
            return None
        at = bytes(x[:9]).find(marker)
        if at < 0:
            if gate_failed:
                # Not a plausible FST prefix and no marker to explain the damage
                # (for example the legacy 131,200-byte BMS files, whose text
                # production already reads correctly): leave it to the legacy
                # decoder rather than guess.
                return None
        else:
            # A marker that starts inside the prefix (or ends inside the first
            # message bytes): the prefix is damaged, and any part of the marker
            # past byte 6 replaced the start of the message.
            prefix_damaged = at < 6
            if at + 4 > 6:
                start = at + 4
                lost = at + 4 - 6
                lead = cls.corrupted_span_display(lost)
                segments.append(('gap', lost))
        body = bytes(x[start:])
        parts = []
        parse = bytearray()
        i = 0
        run = bytearray()
        parse_ok = True
        undecoded = False
        terminated = body.endswith(b'\x00')
        while i < len(body):
            if body[i:i + 4] == marker:
                if run:
                    segments.append(('t', run.decode('ascii')))
                    parts.append(run.decode('ascii'))
                    run = bytearray()
                parts.append(cls.corrupted_span_display(4))
                # A marker that is the last four bytes of the payload covers the message's NUL
                # terminator (every undamaged message ends with one): only three message
                # characters are lost there. 'tgap' tells the restorer so.
                segments.append(('tgap', 3) if i + 4 == len(body) else ('gap', 4))
                lost += 4
                i += 4
                continue
            if body[i] == 0:
                break
            if 0x20 <= body[i] <= 0x7e:
                run.append(body[i])
                parse.append(body[i])
                i += 1
                continue
            if body[i] == 0x0a:
                j = i
                while j < len(body) and body[j] == 0x0a:
                    j += 1
                if j >= len(body) or body[j] == 0:
                    i = j                      # trailing newline(s): dropped
                    continue
                run.extend(body[i:j])          # a newline inside the message: kept
                parse_ok = False
                i = j
                continue
            # a damaged tail: show the rest of the message as undecoded bytes
            parse_ok = False
            undecoded = True
            if run:
                segments.append(('t', run.decode('ascii')))
                parts.append(run.decode('ascii'))
                run = bytearray()
            j = i
            while j < len(body) and body[j] != 0 and body[j:j + 4] != marker:
                j += 1
            parts.append(cls.undecoded_hex_display(body[i:j]))
            i = j
        if run:
            segments.append(('t', run.decode('ascii')))
            parts.append(run.decode('ascii'))
        display = lead + ''.join(parts)
        parse_text = parse.decode('ascii') if parse_ok and parse else None
        result = {'display': display, 'parse_text': parse_text, 'bytes_lost': lost,
                  'prefix_damaged': prefix_damaged, 'restored': None, 'display_restored': None,
                  # undamaged message in every respect: no marker, nothing undecoded, NUL terminated
                  'intact_text': not lost and not undecoded and terminated and '\n' not in display}
        if lost and board is not None and not undecoded and any(k in ('gap', 'tgap') for k, _ in segments):
            restored = cls._gen3_restore(segments, board)
            if restored is not None:
                result['restored'] = restored
                out, off = [], 0
                spans = iter(restored['spans'])
                for kind, val in segments:
                    if kind == 't':
                        out.append(val)
                    else:
                        sp = next(spans)
                        out.append('{restored: %s}' % sp['text'] if sp['length'] else '')
                result['display_restored'] = ''.join(out)
        if cls.gen3_text_observer is not None:
            cls.gen3_text_observer(result, segments, board)
        return result

    @classmethod
    def gen3_debug_message(cls, x, board=None):
        """Types 0xFD on the FST path: the message after the 6-byte prefix, with
        the same content-based handling as the legacy debug_message(). board
        selects the restoration table (see gen3_text_message)."""
        rendered = cls.gen3_text_message(x, board)
        if rendered is None:
            return cls.debug_message(x)
        restored = rendered['restored']
        if restored is not None:
            structured = cls._gen3_text_structured(restored['text'])
            if structured is not None:
                structured = dict(structured)
                structured['from_restored_text'] = True
            entry = cls._debug_text_entry(rendered['display_restored'], structured)
            entry['text_restored'] = True
            entry['restored_spans'] = restored['spans']
            entry['restoration_kind'] = restored['kind']
            entry['restoration_reading'] = restored['reading']
            entry['template_id'] = restored['template_id']
            # the line as the unrestored decoder shows it (same prefix handling), original corrupted span included
            entry['event_as_read'] = cls._debug_text_entry(rendered['display'], None)['event']
            if '\n' in entry['event']:
                entry['event_has_newline'] = True
            return entry
        structured = cls._gen3_text_structured(rendered['parse_text'])
        entry = cls._debug_text_entry(rendered['display'], structured)
        if rendered['bytes_lost'] and not any(c.isalnum() for c in re.sub(r'\{[^}]*\}', '', rendered['display'])):
            # Nothing of the message survived: the convention for a destroyed
            # entry, event shown as the span tag, flags set on structured_data.
            sd = dict(entry.get('structured_data') or {})
            cls.mark_bytes_corrupted(sd, rendered['bytes_lost'])
            entry['structured_data'] = sd
            entry['log_level'] = entry.get('log_level') or 'WARNING'
        if '\n' in entry['event']:
            entry['event_has_newline'] = True
        return entry

    @classmethod
    def gen3_text_event(cls, x, board=None):
        """Structured numbers from a Gen3 0xFD text entry, or None. See
        gen3_text_message() for the text handling. A line restored from the
        template table is parsed from the restored text and the result carries
        from_restored_text."""
        rendered = cls.gen3_text_message(x, board)
        if rendered is None:
            return None
        if rendered['restored'] is not None:
            data = cls._gen3_text_structured(rendered['restored']['text'])
            if data is None:
                return None
            data = dict(data)
            data['from_restored_text'] = True
            return data
        return cls._gen3_text_structured(rendered['parse_text'])

    @classmethod
    def _gen3_text_structured(cls, text):
        if not text:
            return None
        for kind, pattern in cls.GEN3_TEXT_PATTERNS:
            m = pattern.fullmatch(text)
            if not m:
                continue
            g = m.groups()
            if kind == 'limits':
                return {'text': text, 'text_event': 'limits',
                        'limit_direction': 'discharge' if g[0] == 'Disch' else 'charge',
                        'limit_curr': int(g[1]), 'limit_cap': int(g[2]),
                        # 2147483647 (0x7fffffff) is the firmware's "no active
                        # limit" value, not a limit.
                        'limit_act': None if int(g[3]) in cls.GEN3_TEXT_UNSET_VALUES else int(g[3]),
                        'limit_pow': int(g[4])}
            if kind == 'twelve_volt':
                return {'text': text, 'text_event': 'twelve_volt_charge',
                        'charge_phase': g[0].lower(),
                        'dc_dc_volts': int(g[1]) / 1e6, 'battery_volts': int(g[2]) / 1e6,
                        'combined_volts': int(g[3]) / 1e6, 'ambient_temperature_c': int(g[4])}
            if kind in ('module', 'module_short'):
                data = {'text': text, 'text_event': 'module_registration',
                        'module_number': int(g[0]), 'module_voltage_volts': int(g[1]) / 1000.0}
                if kind == 'module':
                    data['brick_count'] = int(g[2])
                return data
            if kind == 'fault':
                if g[1] not in cls.GEN3_FAULT_CODES:
                    return None
                data = {'text': text, 'text_event': 'fault', 'fault_state': g[0], 'fault_code': g[1]}
                if g[2] is not None:
                    data['fault_sets_in_seconds'] = int(g[2])
                return data
            if kind == 'state':
                if g[0] not in cls.GEN3_BMS_STATES:
                    return None
                # the state's name, under the key the 0x4B-0x4D records use for it
                # (bms_state is the number there)
                return {'text': text, 'text_event': 'bms_state', 'bms_state_label': g[0]}
            if kind == 'hibernate':
                seconds = int(g[0])
                return {'text': text, 'text_event': 'hibernate', 'hibernate_seconds': seconds,
                        'storage_mode': seconds == cls.GEN3_STORAGE_MODE_SECONDS}
            if kind == 'precharge':
                return {'text': text, 'text_event': 'precharge', 'precharge_percent': int(g[0])}
        return None

    @classmethod
    def debug_message(cls, x):
        # Extract the debug message string
        message = BinaryTools.unpack_str(x, 0x0, count=len(x) - 1)
        return cls._debug_text_entry(message, cls._legacy_gen3_structured(x))

    # Legacy BMS text lines written with the time bytes out of step (seen
    # only in BMS logs that carry no "Rev:NN,Build:" boot line):
    # - shape A: block byte 4 is 00, byte 5 is the time's top byte and the
    #   text starts at byte 6 with the level word and a space, no colon;
    # - shape B: three time bytes, then the whole text from byte 4 ("DEBUG:
    #   ..."); the length byte counts one byte more than the entry holds, so
    #   its last counted byte is the next entry's 0xb2.
    LEGACY_BMS_TEXT_LEVEL_SPACE = re.compile(rb'(DEBUG|INFO|ERROR|WARNING) ')
    LEGACY_BMS_TEXT_LEVEL_COLON = re.compile(rb'(DEBUG|INFO|ERROR|WARNING): ')

    @classmethod
    def legacy_bms_text_shape_a(cls, block):
        """The level word of an unescaped legacy BMS block of shape A (see
        above), else None."""
        if len(block) > 7 and block[0] == 0xfd and block[4] == 0:
            match = cls.LEGACY_BMS_TEXT_LEVEL_SPACE.match(bytes(block[6:]))
            if match:
                return match.group(1).decode('ascii')
        return None

    @classmethod
    def legacy_bms_text_shape_b(cls, log_data, sync, length):
        """For the legacy BMS entry at sync whose length byte is length: the
        length of the next entry when this one is of shape B (see above) and
        a whole entry starts at its last counted byte (that entry's own
        length ends on a 0xb2 or at the end of the data), else None."""
        end = sync + length
        if length < 8 or end > len(log_data) or log_data[end - 1] != 0xb2 or log_data[end - 2] != 0:
            return None
        try:
            block = BinaryTools.unescape_block(log_data[sync + 2:end - 1])
        except Exception:
            return None
        if block[0] != 0xfd or not cls.LEGACY_BMS_TEXT_LEVEL_COLON.match(bytes(block[4:])):
            return None
        next_length = log_data[end] if end < len(log_data) else 0
        next_end = end - 1 + next_length
        if next_length < 7 or not (next_end == len(log_data) or (next_end < len(log_data) and log_data[next_end] == 0xb2)):
            return None
        return next_length

    @classmethod
    def legacy_bms_text_one_short(cls, log_data, sync, length):
        """The entry at sync decoded as shape B: the message from block byte
        4, and no time (its three time bytes are not a reading)."""
        block = BinaryTools.unescape_block(log_data[sync + 2:sync + length - 1])
        entry = cls.debug_message(block[4:])
        entry['time'] = 'Unknown'
        entry['original_timestamp'] = None
        if not entry.get('log_level'):
            entry['log_level'] = event_log_level(entry.get('event', ''))
        entry['message_type'] = '0xFD'
        return entry

    @classmethod
    def _legacy_gen3_structured(cls, x):
        """Exactly what debug_message() already did for any payload that
        carries a plausible FST sub-second value in its first four bytes: add
        structured numbers parsed from payload[6:]. Kept byte-for-byte so that
        entries outside the FST path (for example files whose log_version is
        unknown) render as they did; plain-text legacy entries never pass the
        gate and are unaffected."""
        if len(x) <= 6 or BinaryTools.unpack('uint32', x, 0) > cls.FST_SUBSECOND_MAX_US:
            return None
        raw = bytes(x[6:]).replace(cls.GEN3_TEXT_ARTIFACT, b'').split(b'\x00')[0]
        if not raw or not all(0x20 <= b <= 0x7e for b in raw):
            return None
        return cls._gen3_text_structured(raw.decode('ascii'))

    @classmethod
    def _debug_text_entry(cls, message, gen3_structured=None):
        """The content-based half of debug_message(), shared by the legacy
        path (message read from payload byte 0) and the Gen3 path (message
        from gen3_text_message()). gen3_structured, when given, is added as
        structured_data after improve_message_parsing() has been applied
        exactly as parse_entry() would have applied it."""
        log_level = None

        # Check if this is a SOC data message and optimize it directly
        if message.startswith('SOC:'):
            log_level = 'STATE'
            soc_data = message[4:]  # Remove 'SOC:' prefix
            if ',' in soc_data:
                values = [v.strip() for v in soc_data.split(',')]
                if len(values) >= 11:  # Extended format (11+ values)
                    # Parse numeric values safely
                    def safe_int(val):
                        try:
                            return int(val)
                        except ValueError:
                            return val

                    pack_voltage_mv = safe_int(values[3]) if len(values) > 3 else 0
                    voltage_max_mv = safe_int(values[8]) if len(values) > 8 else 0
                    voltage_min_1_mv = safe_int(values[9]) if len(values) > 9 else 0
                    voltage_min_2_mv = safe_int(values[10]) if len(values) > 10 else 0

                    # Build structured data dictionary directly
                    structured_data = {
                        'soc_raw_1': safe_int(values[0]) if len(values) > 0 else 0,
                        'soc_raw_2': safe_int(values[1]) if len(values) > 1 else 0,
                        'soc_raw_3': safe_int(values[2]) if len(values) > 2 else 0,
                        # The fourth value is the pack's nominal capacity in mAh
                        # (it equals the capacity the BMS prints in its own
                        # capacity messages), not a pack voltage: the voltage
                        # keys are kept, as None.
                        'pack_voltage_volts': None,
                        'pack_voltage_mv': None,
                        'nominal_capacity_mah': pack_voltage_mv,
                        'soc_percent_1': safe_int(values[4]) if len(values) > 4 else 0,
                        'soc_percent_2': safe_int(values[5]) if len(values) > 5 else 0,
                        'soc_percent_3': safe_int(values[6]) if len(values) > 6 else 0,
                        'balance_count': safe_int(values[7]) if len(values) > 7 else 0,
                        'voltage_max_volts': round(voltage_max_mv / 1000.0, 3) if isinstance(voltage_max_mv, int) else voltage_max_mv,
                        'voltage_min_1_volts': round(voltage_min_1_mv / 1000.0, 3) if isinstance(voltage_min_1_mv, int) else voltage_min_1_mv,
                        'voltage_min_2_volts': round(voltage_min_2_mv / 1000.0, 3) if isinstance(voltage_min_2_mv, int) else voltage_min_2_mv,
                        'voltage_max': voltage_max_mv,  # Deprecated, use voltage_max_volts
                        'voltage_min_1': voltage_min_1_mv,  # Deprecated, use voltage_min_1_volts
                        'voltage_min_2': voltage_min_2_mv,  # Deprecated, use voltage_min_2_volts
                        'current_ma': safe_int(values[11]) if len(values) > 11 else None,
                        'current_amps': round(safe_int(values[11]) / 1000.0, 3) if len(values) > 11 and isinstance(safe_int(values[11]), int) else None
                    }

                    cls.withhold_damaged_soc_data(structured_data, (
                        'soc_percent_1', 'soc_percent_2', 'soc_percent_3'),
                        ('voltage_max', 'voltage_min_1', 'voltage_min_2'), ('current_amps',))

                    # Generate legacy conditions string for backward compatibility
                    legacy_conditions = message  # Keep original debug message

                    return {
                        'event': 'SOC Data',
                        'log_level': log_level,
                        'structured_data': structured_data,  # NEW: Direct structured data
                        'conditions': legacy_conditions  # LEGACY: For backward compatibility
                    }
                elif len(values) == 8:  # Compact format (8 values)
                    # Handle compact format similarly
                    def safe_int(val):
                        try:
                            return int(val)
                        except ValueError:
                            return val

                    pack_voltage_mv = safe_int(values[3])
                    structured_data = {
                        'soc_raw_1': safe_int(values[0]),
                        'soc_raw_2': safe_int(values[1]),
                        'soc_raw_3': safe_int(values[2]),
                        # nominal capacity in mAh, not a pack voltage (see the
                        # extended format above)
                        'pack_voltage_mv': None,
                        'pack_voltage_volts': None,
                        'nominal_capacity_mah': pack_voltage_mv,
                        'soc_percent_1': safe_int(values[4]),
                        'soc_percent_2': safe_int(values[5]),
                        'soc_percent_3': safe_int(values[6]),
                        'balance_or_current': safe_int(values[7])  # Could be balance count or current
                    }
                    cls.withhold_damaged_soc_data(structured_data, ('soc_percent_1', 'soc_percent_2', 'soc_percent_3'), (), ())

                    return {
                        'event': 'SOC Data',
                        'log_level': log_level,
                        'structured_data': structured_data,  # NEW: Direct structured data
                        'conditions': message  # LEGACY: For backward compatibility
                    }

        # The level prefix and the space after it are removed. Only the
        # prefix itself is cut, so a line whose next character is not a space
        # (a marker span tag, "{corrupted: ...}" or "{restored: ...}", where
        # the marker took the space) keeps that character.
        for prefix, level in (('DEBUG:', 'DEBUG'), ('INFO:', 'INFO'), ('ERROR:', 'ERROR'), ('WARNING:', 'WARNING')):
            if message.startswith(prefix):
                message = message[len(prefix):].strip()
                log_level = level
                break

        # Check if this is a charger debug message and optimize it directly
        if message.startswith('Charger ') and 'SN:' in message and 'SW:' in message:
            import re

            # Pattern to match various charger message formats:
            # "Charger 6 Stopped SN:2329104 SW:209 236Vac  50Hz EVSE  8A"
            # "Charger 6 Charging SN:2329104 SW:209 237Vac 50Hz EVSE 16A"
            # "Charger 6 Charging SN:2329104 SW:209 237Vac  50Hz EVSE 16A" (extra spaces)
            charger_pattern = r'Charger\s+(\d+)\s+(\w+)\s+SN:(\d+)\s+SW:(\d+)\s+(\d+)Vac\s+(\d+)Hz\s+EVSE\s+(\d+)A'
            match = re.search(charger_pattern, message)

            if match:
                charger_num, status, serial_num, sw_version, voltage_ac, frequency, evse_current = match.groups()

                # Build structured data dictionary
                structured_data = {
                    'charger_number': int(charger_num),
                    'status': status,
                    'serial_number': serial_num,
                    'software_version': int(sw_version),
                    'voltage_ac': int(voltage_ac),
                    'frequency_hz': int(frequency),
                    'evse_current_amps': int(evse_current)
                }

                return {
                    'event': 'Charger Status',
                    'log_level': log_level,
                    'structured_data': structured_data,  # NEW: Direct structured data
                    'conditions': message  # LEGACY: For backward compatibility
                }
            else:
                # If pattern doesn't match exactly, still try to extract some basic charger info
                basic_charger_pattern = r'Charger (\d+) (\w+)'
                basic_match = re.search(basic_charger_pattern, message)
                if basic_match:
                    charger_num, status = basic_match.groups()
                    return {
                        'event': 'Charger Status',
                        'log_level': log_level,
                        'structured_data': {
                            'charger_number': int(charger_num),
                            'status': status,
                            'raw_message': message  # Include full message for unknown formats
                        },
                        'conditions': message
                    }

        # For other debug messages, return as normal. A recognised Gen3 text
        # line (Gen3 path only) additionally gets structured_data.
        if gen3_structured is not None:
            # parse_entry() skips improve_message_parsing() for any entry that
            # already carries structured_data, so apply it here, exactly as
            # parse_entry() would have (same arguments), to keep event and
            # conditions identical to what these entries rendered before.
            improved_event, improved_conditions = improve_message_parsing(message, '')[:2]
            return {
                'event': improved_event,
                'conditions': improved_conditions,
                'log_level': cls.fault_state_log_level(improved_event, gen3_structured) or log_level,
                'structured_data': gen3_structured
            }
        return {
            'event': message,
            'log_level': cls.fault_state_log_level(message) or log_level
        }

    # Gen3 fault text, "Fault set|pending|cleared: NAME": the level follows the
    # fault state instead of the FAULT keyword in determine_log_level(), which
    # made every state ERROR. A fault that is set is active; a pending one
    # will set unless it clears in time; a cleared one has ended.
    FAULT_STATE_LOG_LEVELS = {'set': 'ERROR', 'pending': 'WARNING', 'cleared': 'INFO'}
    _FAULT_STATE_TEXT = re.compile(r'Fault (set|pending|cleared): ')

    @classmethod
    def fault_state_log_level(cls, event, structured=None):
        """The level for a fault state entry, or None for any other entry. The
        state comes from the parsed text (structured_data fault_state, which a
        restored line also carries), else from the event text itself when it
        starts with the fault prefix (a fault code the table does not know, or
        a fault_state withheld under a page marker)."""
        state = None
        if isinstance(structured, dict) and structured.get('text_event') == 'fault':
            state = structured.get('fault_state')
        if state is None:
            m = cls._FAULT_STATE_TEXT.match(event or '')
            state = m.group(1) if m else None
        return cls.FAULT_STATE_LOG_LEVELS.get(state)

    @classmethod
    def board_status(cls, x):
        causes = {
            0x04: 'Software',
        }

        return {
            'event': 'BMS Reset',
            'conditions': causes.get(BinaryTools.unpack('uint8', x, 0x00),
                                     'Unknown')
        }

    @classmethod
    def key_state(cls, x):
        # Extract binary data once
        key_on = BinaryTools.unpack('bool', x, 0x0)
        key_state_text = convert_bit_to_on_off(key_on)

        # Build structured data
        structured_data = {
            'key_on': key_on,
            'key_state': key_state_text,
            'is_key_on': key_on,
            'is_key_off': not key_on
        }

        # Generate legacy event string for backward compatibility
        event_name = 'Key ' + key_state_text + (' ' if key_on else '')

        return {
            'event': event_name,
            'structured_data': structured_data
        }

    @classmethod
    def battery_can_link_up(cls, x):
        return {
            'event': 'Module {module:02} CAN Link Up'.format(
                module=BinaryTools.unpack('uint8', x, 0x0)
            )
        }

    @classmethod
    def battery_can_link_down(cls, x):
        return {
            'event': 'Module {module:02} CAN Link Down'.format(
                module=BinaryTools.unpack('uint8', x, 0x0)
            )
        }

    @classmethod
    def sevcon_can_link_up(cls, _):
        return {
            'event': 'Sevcon CAN Link Up'
        }

    @classmethod
    def sevcon_can_link_down(cls, x):
        return {
            'event': 'Sevcon CAN Link Down'
        }

    # Riding and Disarmed rows written before the battery reported: on a
    # full-length record everything from the pack voltage to the odometer
    # (payload bytes 4-26) is zero, while the pack temperatures, and on some
    # rows the SOC, carry values. A pack of 0 V cannot be a reading, so that
    # block was not written; the SOC is part of it when it is 0 too, and the
    # two pack temperatures when the whole record is zero.
    STATUS_FULL_LEN = 27

    @classmethod
    def status_block_unwritten(cls, x):
        """True when a Riding or Disarmed record is full length and its
        bytes 4-26 (pack voltage through odometer) are all zero."""
        return len(x) >= cls.STATUS_FULL_LEN and not any(x[4:cls.STATUS_FULL_LEN])

    @classmethod
    def status_row_damaged(cls, sd):
        """The ROW_DAMAGE_LIMITS test on a decoded Riding, Disarmed or
        Charging record (structured_data as built, the no-reading values
        already None). The odometer is not part of it."""
        pack = sd.get('pack_voltage_volts')
        return cls.row_values_damaged(
            volts_mv=(None if pack is None else pack * 1000,), socs=(sd.get('state_of_charge_percent'),),
            amps=(sd.get('battery_current_amps'), sd.get('motor_current_amps')), rpm=(sd.get('motor_rpm'),),
            pack_temps=(sd.get('pack_temp_high_celsius'), sd.get('pack_temp_low_celsius')),
            temps=(sd.get('motor_temp_celsius'), sd.get('controller_temp_celsius'), sd.get('ambient_temp_celsius')))

    # Riding and Disarmed rows written while part of the battery block was not:
    # - SOC 0 on a pack of 100 V or more while both pack temperatures are the
    #   no-reading value: the record shows the battery was not reporting, so
    #   the SOC is no reading (the pack voltage is the MBB's own and stays).
    #   With pack temperatures read, SOC 0 at such packs is left as read:
    #   SOC 1-3% sits at the same pack voltages on as many rows.
    # - a pack under 50 V next to an SOC over 10%: a pack that holds charge
    #   cannot read that low, so the pack is no reading.
    STATUS_SOC_ZERO_FULL_PACK_VOLTS = 100
    STATUS_LOW_PACK_VOLTS = 50
    STATUS_LOW_PACK_MIN_SOC = 10

    @classmethod
    def status_partly_unwritten(cls, sd, pack_temp_high_raw, pack_temp_low_raw):
        """Apply the two rules above to a Riding or Disarmed structured_data
        (as built); the raw pack temperature bytes tell the no-reading value
        from a short record."""
        soc, pack = sd.get('state_of_charge_percent'), sd.get('pack_voltage_volts')
        no_temps = pack_temp_high_raw == cls.LEGACY_MBB_NO_TEMP_C and pack_temp_low_raw in (cls.LEGACY_MBB_NO_TEMP_C, 127)
        if soc == 0 and pack is not None and pack >= cls.STATUS_SOC_ZERO_FULL_PACK_VOLTS and no_temps:
            sd['state_of_charge_percent'] = None
        elif soc is not None and soc > cls.STATUS_LOW_PACK_MIN_SOC and pack is not None and pack < cls.STATUS_LOW_PACK_VOLTS:
            sd['pack_voltage_volts'] = None

    @classmethod
    def run_status(cls, x):
        mod_translate = {
            0x00: '00',
            0x01: '10',
            0x02: '01',
            0x03: '11',
        }

        # Extract raw binary data once into structured format
        # Pack temperatures are signed bytes (the firmware renderer reads
        # them with ldrsb in Riding, Charging and Disarmed alike): below
        # freezing, and the -100 C invalid-thermistor value, read as uint8
        # gave 156..255 C. analysis/legacy_mbb_disarmed_current.md.
        # Early firmware writes this record 21 bytes long, without ambient
        # temperature and odometer; a field the record does not hold is None,
        # not the 0 the zero padding would give.
        fit = BinaryTools.unpack_fit
        pack_temp_hi, pack_temp_low = cls.legacy_pack_temps(fit('int8', x, 0x0), fit('int8', x, 0x1))
        soc = fit('uint16', x, 0x2)
        pack_voltage = none_if_any_none(convert_mv_to_v, BinaryTools.not_fill(fit('uint32', x, 0x4), 0x7fffffff, 0xffffffff))
        motor_temp = cls.legacy_temp(fit('int16', x, 0x8))
        controller_temp = cls.legacy_temp(fit('int16', x, 0xa))
        rpm = fit('uint16', x, 0xc)
        battery_current = fit('int16', x, 0x10)
        mods_raw = fit('uint8', x, 0x12)
        mods = None if mods_raw is None else mod_translate.get(mods_raw, 'Unknown')
        motor_current = fit('int16', x, 0x13)
        ambient_temp = cls.legacy_temp(fit('int16', x, 0x15))
        odometer = BinaryTools.not_fill(fit('uint32', x, 0x17), 0xffffffff)
        if cls.status_block_unwritten(x):
            pack_voltage = motor_temp = controller_temp = rpm = battery_current = None
            mods_raw = mods = motor_current = ambient_temp = odometer = None
            if soc == 0:
                soc = None
            if not any(x[0:2]):
                pack_temp_hi = pack_temp_low = None   # the whole record is zero

        # Build structured data dictionary
        structured_data = {
            'pack_temp_high_celsius': pack_temp_hi,
            'pack_temp_low_celsius': pack_temp_low,
            'state_of_charge_percent': soc,
            'pack_voltage_volts': pack_voltage,
            'motor_temp_celsius': motor_temp,
            'controller_temp_celsius': controller_temp,
            'motor_rpm': rpm,
            'battery_current_amps': battery_current,
            'motor_current_amps': motor_current,
            'ambient_temp_celsius': ambient_temp,
            'odometer_km': odometer,
            'mods': mods,
            'mods_raw': mods_raw
        }
        # A damaged record (ROW_DAMAGE_LIMITS): every value is withheld
        if cls.status_row_damaged(structured_data):
            cls.withhold_damaged_row(structured_data)
        else:
            cls.status_partly_unwritten(structured_data, fit('int8', x, 0x0), fit('int8', x, 0x1))
        sd = structured_data

        # Generate legacy conditions string for backward compatibility
        legacy_conditions = (
            'PackTemp: h {pack_temp_hi}C, l {pack_temp_low}C, '
            'PackSOC:{soc}%, '
            'Vpack:{pack_voltage}V, '
            'MotAmps:{motor_current}, BattAmps:{battery_current}, '
            'Mods: {mods}, '
            'MotTemp:{motor_temp}C, CtrlTemp:{controller_temp}C, '
            'AmbTemp:{ambient_temp}C, '
            'MotRPM:{rpm}, '
            'Odo:{odometer}km').format(
                pack_temp_hi=text_or_na(sd['pack_temp_high_celsius']),
                pack_temp_low=text_or_na(sd['pack_temp_low_celsius']),
                soc=text_or_na(sd['state_of_charge_percent'], '3d'),
                pack_voltage=text_or_na(sd['pack_voltage_volts'], '7.3f'),
                motor_temp=text_or_na(sd['motor_temp_celsius'], '4d'),
                controller_temp=text_or_na(sd['controller_temp_celsius'], '4d'),
                rpm=text_or_na(sd['motor_rpm'], '4d'),
                battery_current=text_or_na(sd['battery_current_amps'], '4d'),
                mods=text_or_na(sd['mods']),
                motor_current=text_or_na(sd['motor_current_amps'], '4d'),
                ambient_temp=text_or_na(sd['ambient_temp_celsius'], '4d'),
                odometer=text_or_na(sd['odometer_km'], '5d'))

        return {
            'event': 'Riding',
            'structured_data': structured_data,  # NEW: Direct structured data
            'conditions': legacy_conditions  # LEGACY: For backward compatibility
        }

    @classmethod
    def charging_status(cls, x):
        # Extract raw binary data once into structured format
        # Pack temperatures are signed bytes (the firmware renderer reads
        # them with ldrsb in Riding, Charging and Disarmed alike): below
        # freezing, and the -100 C invalid-thermistor value, read as uint8
        # gave 156..255 C. analysis/legacy_mbb_disarmed_current.md.
        # Early firmware writes this record 13 bytes long, without ambient
        # temperature; a field the record does not hold is None.
        fit = BinaryTools.unpack_fit
        pack_temp_hi, pack_temp_low = cls.legacy_pack_temps(fit('int8', x, 0x00), fit('int8', x, 0x01))
        soc = fit('uint16', x, 0x02)
        pack_voltage = none_if_any_none(convert_mv_to_v, BinaryTools.not_fill(fit('uint32', x, 0x4), 0x7fffffff, 0xffffffff))
        battery_current = fit('int8', x, 0x08)
        mods = fit('uint8', x, 0x0c)
        ambient_temp = cls.legacy_temp(fit('int8', x, 0x0d))
        # MbbChgEn: the firmware renderer prints Yes when byte 0x0a is non-zero
        # and No when it is zero. It is 0 while charging pauses (current ~0 A,
        # SOC flat) and 1 while the battery takes charge. None when the record
        # is too short to hold the byte. analysis/legacy_mbb_disarmed_current.md.
        mbb_charge_enabled = bool(x[0x0a]) if len(x) > 0x0a else None

        # Build structured data dictionary
        structured_data = {
            'pack_temp_high_celsius': pack_temp_hi,
            'pack_temp_low_celsius': pack_temp_low,
            'ambient_temp_celsius': ambient_temp,
            'state_of_charge_percent': soc,
            'pack_voltage_volts': pack_voltage,
            'battery_current_amps': battery_current,
            'mods': mods,
            'mbb_charge_enabled': mbb_charge_enabled,
            'bms_charge_enabled': False  # Always false based on message format
        }
        # A damaged record (ROW_DAMAGE_LIMITS): every value is withheld; the
        # BMS charge-enabled constant stays.
        if cls.status_row_damaged(structured_data):
            cls.withhold_damaged_row(structured_data, keep=('bms_charge_enabled',))
        sd = structured_data
        mbb_charge_enabled = sd['mbb_charge_enabled']

        # Generate legacy conditions string for backward compatibility
        legacy_conditions = (
            'PackTemp: h {pack_temp_hi}C, l {pack_temp_low}C, AmbTemp: {ambient_temp}C, '
            'PackSOC:{soc}%, Vpack:{pack_voltage}V, BattAmps: {battery_current}, '
            'Mods: {mods}, MbbChgEn: {mbb_chg_en}, BmsChgEn: No').format(
                pack_temp_hi=text_or_na(sd['pack_temp_high_celsius']),
                pack_temp_low=text_or_na(sd['pack_temp_low_celsius']),
                ambient_temp=text_or_na(sd['ambient_temp_celsius']),
                soc=text_or_na(sd['state_of_charge_percent'], '3d'),
                pack_voltage=text_or_na(sd['pack_voltage_volts'], '7.3f'),
                battery_current=text_or_na(sd['battery_current_amps'], '3d'),
                mods=text_or_na(sd['mods'], '02b'),
                mbb_chg_en='n/a' if mbb_charge_enabled is None else ('Yes' if mbb_charge_enabled else 'No'))

        return {
            'event': 'Charging',
            'structured_data': structured_data,  # NEW: Direct structured data
            'conditions': legacy_conditions  # LEGACY: For backward compatibility
        }

    @classmethod
    def sevcon_status(cls, x):
        cause = {
            0x4681: 'Preop',
            0x4884: 'Sequence Fault',
            0x4981: 'Throttle Fault',
        }

        # Extract binary data once
        fit = BinaryTools.unpack_fit
        error_code = fit('uint16', x, 0x00)
        sevcon_code = fit('uint16', x, 0x02)
        error_reg = fit('uint8', x, 0x04)
        additional_data = x[5:] if len(x) > 5 else []

        def hex_or_none(value, width):
            return None if value is None else f'0x{value:0{width}X}'

        # Build structured data
        structured_data = {
            'error_code': error_code,
            'error_code_hex': hex_or_none(error_code, 4),
            'sevcon_error_code': sevcon_code,
            'sevcon_error_code_hex': hex_or_none(sevcon_code, 4),
            'error_register': error_reg,
            'error_register_hex': hex_or_none(error_reg, 2),
            'additional_data_hex': [f'{c:02X}' for c in additional_data],
            'additional_data_raw': list(additional_data),
            'cause': cause.get(sevcon_code, 'Unknown'),
            'is_known_error': sevcon_code in cause
        }

        # Generate legacy conditions string for backward compatibility
        legacy_conditions = ('Error Code: {code}, Error Reg: {reg}, '
                           'Sevcon Error Code: {sevcon_code}, Data: {data}, {cause}').format(
                              code=hex_or_none(error_code, 4) or 'n/a',
                              reg=hex_or_none(error_reg, 2) or 'n/a',
                              sevcon_code=hex_or_none(sevcon_code, 4) or 'n/a',
                              data=' '.join([f'{c:02X}' for c in additional_data]),
                              cause=cause.get(sevcon_code, 'Unknown')
                          )

        entry = {
            'event': 'SEVCON CAN EMCY Frame',
            'structured_data': structured_data,
            'conditions': legacy_conditions
        }
        # CANopen error register: non-zero while the controller reports an
        # active error (a frame with register 0 is an error reset). Warning,
        # not Error: which error codes are routine is not known yet. The event
        # text is the same either way, so the level is set here.
        if error_reg:
            entry['log_level'] = 'WARNING'
        return entry

    @classmethod
    def charger_status(cls, x):
        states = {
            0x00: 'Disconnected',
            0x01: 'Connected',
        }

        name = {
            0x00: 'Calex 720W',
            0x01: 'Calex 1200W',
            0x02: 'External Chg 0',
            0x03: 'External Chg 1',
        }

        # Extract binary data once
        charger_state_code = BinaryTools.unpack('uint8', x, 0x1)
        charger_id = BinaryTools.unpack('uint8', x, 0x0)
        state_name = states.get(charger_state_code, 'Unknown')
        charger_name = name.get(charger_id, 'Unknown')

        # Build structured data
        structured_data = {
            'charger_id': charger_id,
            'charger_name': charger_name,
            'state_code': charger_state_code,
            'state': state_name,
            'is_connected': charger_state_code == 0x01,
            'is_calex_720w': charger_id == 0x00,
            'is_calex_1200w': charger_id == 0x01,
            'is_external_charger': charger_id in [0x02, 0x03],
            'is_known_charger': charger_id in name
        }

        # Generate legacy event string for backward compatibility
        event_name = '{name} Charger {charger_id} {state:13s}'.format(
            charger_id=charger_id,
            state=state_name,
            name=charger_name
        )

        return {
            'event': event_name,
            'structured_data': structured_data
        }

    @classmethod
    def firmware_build_info(cls, x):
        """Type 0x32: firmware build-info string. Shape confirmed against
        real corpus samples in analysis/type_0x32.md and
        analysis/type_0x32_decode.md: one leading byte of unidentified
        meaning (doesn't block decode and doesn't correlate cleanly with
        anything else checked - captured as opaque data, not interpreted),
        a C-style build date/time string ("Aug  9 2019 14:22:32\\0"), and,
        when anything follows that string's null terminator, one or more
        further null-terminated ASCII fields - a build number and a flash
        bank identifier ("banka"/"bankb") on every real sample seen at
        22, 31, 32, and 38 bytes. The 38-byte form was confirmed directly,
        not assumed from the shorter forms: real samples carry the same
        two fields, just a longer (9-character, hex-shaped) build
        identifier in the first one instead of a 2-3 digit number.

        Anything that doesn't fit this shape - the date string failing to
        parse, or the remainder not being clean null-terminated ASCII -
        falls back to the same raw-hex report unhandled_entry_format()
        already gives this type today, rather than guessing at field
        names for structure that was never verified. One real corpus
        occurrence (in a raw firmware-image file misidentified as a log
        by filename, not a genuine log entry) hits exactly this path.
        """
        null_idx = x.find(b'\x00', 0x1)
        if len(x) < 2 or null_idx == -1:
            return cls.unhandled_entry_format(0x32, x)

        leading_byte = BinaryTools.unpack('uint8', x, 0x0)
        try:
            date_str = x[0x1:null_idx].decode('ascii')
        except UnicodeDecodeError:
            return cls.unhandled_entry_format(0x32, x)

        try:
            build_time = datetime.strptime(date_str, '%b %d %Y %H:%M:%S')
        except ValueError:
            return cls.unhandled_entry_format(0x32, x)

        structured_data = {
            'leading_byte': leading_byte,
            'build_date': build_time.strftime(ZERO_TIME_FORMAT),
        }

        # Bytes after the date string's own null terminator - confirmed
        # empty on the 22-byte form, and a build number + flash bank on
        # every longer form seen.
        suffix = x[null_idx + 1:]
        if suffix:
            parts = suffix.split(b'\x00')
            # A clean run of null-terminated ASCII fields splits into N
            # field strings plus one trailing empty part (the byte past
            # the last field's own terminator). Anything else - a
            # dangling unterminated tail, or a field that isn't printable
            # ASCII - is structure this report never confirmed; reported
            # as raw hex instead of naming fields that were never seen.
            clean = len(parts) > 1 and parts[-1] == b''
            field_strs = []
            if clean:
                for part in parts[:-1]:
                    try:
                        field_str = part.decode('ascii')
                    except UnicodeDecodeError:
                        clean = False
                        break
                    if not all(32 <= ord(c) < 127 for c in field_str):
                        clean = False
                        break
                    field_strs.append(field_str)

            if clean and field_strs:
                # Confirmed on the 22/31/32/38-byte forms alike: first
                # extra field is a build number (plain digits on the
                # shorter forms, a longer hex-shaped identifier on the
                # 38-byte form - kept as a string either way it doesn't
                # parse as a plain integer), second is the flash bank.
                # Any further fields are outside what's been confirmed
                # for this type - kept, not dropped, under a generic name.
                build_number = field_strs[0]
                structured_data['build_number'] = (
                    int(build_number) if build_number.isdigit() else build_number
                )
                if len(field_strs) >= 2:
                    structured_data['flash_bank'] = field_strs[1]
                if len(field_strs) > 2:
                    structured_data['build_info_extra_fields'] = field_strs[2:]
            else:
                structured_data['build_info_suffix_raw_hex'] = display_bytes_hex(suffix)

        conditions = f"Built {structured_data['build_date']}"
        if 'build_number' in structured_data:
            conditions += f", build {structured_data['build_number']}"
        if 'flash_bank' in structured_data:
            conditions += f", {structured_data['flash_bank']}"

        return {
            'event': 'Firmware Build Info',
            'conditions': conditions,
            'structured_data': structured_data
        }

    # No entry of any type in the FST/Gen3 file set carries a sub-second value
    # above this (the maximum seen is exactly 1,000,000), so a decoder that
    # sees more is not looking at an FST entry. Two legacy BMS files hold a
    # 24-byte ASCII text entry of type 0x4F that passes every other check.
    FST_SUBSECOND_MAX_US = 1000000

    # No entry of any type in the FST/Gen3 file set carries a sub-second value
    # above this (the maximum seen is exactly 1,000,000), so a decoder that
    # sees more is not looking at an FST entry. Two legacy BMS files hold a
    # 24-byte ASCII text entry of type 0x4F that passes every other check.
    FST_SUBSECOND_MAX_US = 1000000

    # No entry of any type in the FST/Gen3 file set carries a sub-second value
    # above this (the maximum seen is exactly 1,000,000), so a decoder that
    # sees more is not looking at an FST entry. Two legacy BMS files hold a
    # 24-byte ASCII text entry of type 0x4F that passes every other check.
    FST_SUBSECOND_MAX_US = 1000000

    # No entry of any type in the FST/Gen3 file set carries a sub-second value
    # above this (the maximum seen is exactly 1,000,000), so a decoder that
    # sees more is not looking at an FST entry. Two legacy BMS files hold a
    # 24-byte ASCII text entry of type 0x4F that passes every other check.
    FST_SUBSECOND_MAX_US = 1000000

    @classmethod
    def fst_entry_prefix(cls, x):
        """The 6-byte prefix at the start of every FST/Gen3 MBB entry payload
        that this parser decodes structurally (types 0x48, 0x4B-0x4D, 0x4F).
        Bytes 0-3 are a little-endian u32 in the range 0-1,000,000 that is
        almost always a multiple of 1000, and are read as the sub-second part
        of the entry's timestamp, in microseconds: sorted by the entry's own
        4-byte seconds field alone this value looks non-monotonic, but taken
        together with it (seconds * 1e6 + this value) it is monotonic in walk
        order except at the ring-buffer wrap point. It is NOT an odometer,
        despite matching odometer_m's scale. See analysis/fst_part1_decoders.md.

        Byte 4 is a per-entry sequence counter (mod 256): in the FST/Gen3
        file set it increases by exactly 1 between 97.3% of adjacent entries
        in walk order (804,148 of 826,535 pairs), for entries of every type,
        not only the ones decoded here. Byte 5 is a marker byte of
        unidentified meaning (mostly 0xf9, 0x02, 0xfc, 0xfb, 0x01).
        """
        return {
            'subsecond_us': BinaryTools.unpack('uint32', x, 0x0),
            'sequence': BinaryTools.unpack('uint8', x, 0x4),
            'marker': BinaryTools.unpack('uint8', x, 0x5),
        }

    # Entry type 0x48: charger table. A 6-byte prefix (see fst_entry_prefix)
    # followed by one 49-byte record per charger unit. Payloads are 55 bytes
    # (one charger) or 104 bytes (two: the second is the first's layout again,
    # not a different structure). Each record, offsets relative to its start
    # (names and layout from John Myers' (atomicdog) Gen3 log format
    # datasheet, charger_details; each field checked against this file set,
    # analysis/gen3_mbb_partials.md section 3):
    #   0-9   name, 10 bytes, ASCII, NUL padded
    #  10-11  flags, u16 (the datasheet's status word)
    #  12-15  DC output voltage, u32 mV
    #  16-17  DC output current, u16: mA on MBB firmware rev 15 and earlier,
    #         A from rev 16 (CHARGER_CURRENT_MA_MAX_REV)
    #  18-19  maximum charge current, u16, mA or A as 16-17
    #  20-23  maximum charge voltage, u32 mV
    #  24     AC input current limit, u8 A
    #  25     charger variant code, u8
    #  26     AC input voltage, u8 V
    #  27-28  AC input current, u16, mA or A as 16-17
    #  29     hertz
    #  30     charger temperature, C, encoded by MBB firmware revision
    #         (CHARGER_TEMPERATURE_*; analysis/gen3_mbb_d3b.md)
    #  31     id (0x10, 0x11, 0x12)
    #  32-33  version, u16 LE
    #  34-37  serial number, u32 LE
    #  38-39  charger type code, u16
    #  40-43  set-point charge voltage, u32 mV
    #  44-45  set-point charge current, u16, mA or A as 16-17
    #  46-47  set-point AC input current, u16 A (A on every revision)
    #  48     enabled flag, u8
    # Evidence for the original fields: analysis/fst_part1_decoders.md.
    CHARGER_RECORD_OFFSET = 6
    CHARGER_RECORD_LEN = 49
    # The four charger currents count mA up to this MBB firmware revision and
    # A after it (the datasheet says rev 7-15; in this file set every record
    # of rev 6-15 reads as mA and every record of rev 16 and later as A).
    CHARGER_CURRENT_MA_MAX_REV = 15
    # Record byte 30, the charger temperature (John Myers' (atomicdog)
    # datasheet: charger temperature, s8 C). Its encoding follows the MBB
    # firmware revision the entry was written under, not the charger:
    #   rev 15 and earlier  u8, C + 50
    #   rev 16-19, 39+      s8, C
    #   rev 20-38           s8, C - 50
    # In each band the value a disabled charger logs (raw 75, 25 and -25
    # respectively) decodes to the same 25 C, and the decoded readings agree
    # across the bands: within 11 minutes of a charge after 3 h or more of
    # rest the charger reads 6 to 8 C above ambient below 1.5 kW and 18 to
    # 20 C above it from 2.5 kW, and an unplugged charger cools to ambient.
    # Revisions not seen in the file set are given their band by range.
    CHARGER_TEMPERATURE_U8_MAX_REV = 15
    CHARGER_TEMPERATURE_U8_OFFSET_C = 50
    CHARGER_TEMPERATURE_SHIFTED_REVS = (20, 38)
    CHARGER_TEMPERATURE_SHIFT_C = 50
    # A disabled charger logs this value in place of a reading (2,015 of the
    # 2,020 disabled, zero-output records that hold 25 or -25 in the file
    # set hold the one their revision's encoding turns into 25 C). It
    # is withheld in a disabled record; in an enabled one it is kept, since
    # 25 C is also a real reading there.
    CHARGER_TEMPERATURE_DEFAULT_C = 25

    @classmethod
    def charger_temperature(cls, record, rev):
        """The charger temperature (record byte 30) in C, by the MBB
        firmware revision the entry was written under; None when that
        revision is not known, and None for the 25 C default a disabled
        charger logs."""
        if not isinstance(rev, int):
            return None
        if rev <= cls.CHARGER_TEMPERATURE_U8_MAX_REV:
            value = BinaryTools.unpack('uint8', record, 30) - cls.CHARGER_TEMPERATURE_U8_OFFSET_C
        else:
            value = BinaryTools.unpack('int8', record, 30)
            low, high = cls.CHARGER_TEMPERATURE_SHIFTED_REVS
            if low <= rev <= high:
                value += cls.CHARGER_TEMPERATURE_SHIFT_C
        if value == cls.CHARGER_TEMPERATURE_DEFAULT_C and not BinaryTools.unpack('uint8', record, 48):
            return None
        return value

    @classmethod
    def charger_current(cls, record, offset, rev):
        """One of the four firmware-dependent charger currents (u16 at
        record offset 16, 18, 27 or 44), in A; None when the revision the entry
        was written under is not known, because the unit is then unknown."""
        if not isinstance(rev, int):
            return None
        raw = BinaryTools.unpack('uint16', record, offset)
        return raw / 1000.0 if rev <= cls.CHARGER_CURRENT_MA_MAX_REV else float(raw)

    @classmethod
    def charger_info(cls, x, firmware=None, timestamp=None):
        """Type 0x48 - charger table (55 or 104 bytes: one or two 49-byte
        charger records after the shared 6-byte prefix).

        The record fields are listed in the comment above. The four
        currents need the MBB firmware revision the entry was written under
        (firmware, a Gen3TelemetryFirmware, at timestamp); without it they
        are None, and so is the charger temperature, whose encoding also
        depends on the revision (charger_temperature). Every record byte is
        now decoded; each record's raw_hex is kept.

        A payload whose length is not the prefix plus a whole number of
        records, or whose name field is not NUL-padded printable ASCII,
        falls back to the raw-hex report unhandled_entry_format() already
        gives this type.
        """
        record_bytes = len(x) - cls.CHARGER_RECORD_OFFSET
        if record_bytes < cls.CHARGER_RECORD_LEN or record_bytes % cls.CHARGER_RECORD_LEN:
            return cls.unhandled_entry_format(0x48, x)

        prefix = cls.fst_entry_prefix(x)
        if prefix['subsecond_us'] > cls.FST_SUBSECOND_MAX_US:
            return cls.unhandled_entry_format(0x48, x)

        rev = firmware.rev_at(timestamp) if firmware is not None and timestamp is not None else None

        chargers = []
        for index in range(record_bytes // cls.CHARGER_RECORD_LEN):
            start = cls.CHARGER_RECORD_OFFSET + index * cls.CHARGER_RECORD_LEN
            record = x[start:start + cls.CHARGER_RECORD_LEN]

            name_field = bytes(record[0:10])
            name_text = name_field.rstrip(b'\x00')
            if not name_text or not all(32 <= c < 127 for c in name_text):
                return cls.unhandled_entry_format(0x48, x)

            chargers.append({
                'name': name_text.decode('ascii').strip(),
                'flags': BinaryTools.unpack('uint16', record, 10),
                'dc_output_mv': BinaryTools.unpack('uint32', record, 12),
                'dc_current_a': cls.charger_current(record, 16, rev),
                'max_charge_current_a': cls.charger_current(record, 18, rev),
                'max_charge_voltage_mv': BinaryTools.unpack('uint32', record, 20),
                'cmd_in_a': BinaryTools.unpack('uint8', record, 24),
                'charger_variant': BinaryTools.unpack('uint8', record, 25),
                'ac_volts_v': BinaryTools.unpack('uint8', record, 26),
                'ac_current_a': cls.charger_current(record, 27, rev),
                'hertz': BinaryTools.unpack('uint8', record, 29),
                'temp_c': cls.charger_temperature(record, rev),
                'id': BinaryTools.unpack('uint8', record, 31),
                'version': BinaryTools.unpack('uint16', record, 32),
                'serial_number': BinaryTools.unpack('uint32', record, 34),
                'status_code': BinaryTools.unpack('uint16', record, 38),
                'setpt_voltage_mv': BinaryTools.unpack('uint32', record, 40),
                'setpt_current_a': cls.charger_current(record, 44, rev),
                'setpt_ac_input_a': BinaryTools.unpack('uint16', record, 46),
                'en_flag': BinaryTools.unpack('uint8', record, 48),
                'raw_hex': bytes(record).hex(),
            })

        structured_data = dict(prefix)
        structured_data['charger_count'] = len(chargers)
        structured_data['chargers'] = chargers

        def amps(value):
            return 'n/a' if value is None else f'{value:g}'

        def temperature(value):
            return '' if value is None else f'temp {value}C, '

        conditions = '; '.join(
            f"{c['name']} id {c['id']}, serial {c['serial_number']}, "
            f"version {c['version']}, {c['hertz']} Hz, "
            f"out {c['dc_output_mv'] / 1000.0:.3f}V {amps(c['dc_current_a'])}A, "
            f"AC {c['ac_volts_v']}V {amps(c['ac_current_a'])}A, "
            f"{temperature(c['temp_c'])}"
            f"{'enabled' if c['en_flag'] else 'disabled'}"
            for c in chargers
        )

        return {
            'event': 'Charger Info',
            'conditions': conditions,
            'structured_data': structured_data
        }

    # FST/Gen3 BMS cell voltage fault set entries in their 7-byte form (13
    # with the 6-byte prefix), the datasheet's layout shared with the clear
    # entries: trigger cell voltage (s16 mV), trigger cell index (u8, 0-27,
    # 0xFF unavailable), pack voltage (s32 mV). Seen for 0x57 (cell
    # overvoltage, set) in MY19 BMS firmware; the datasheet's 63-byte form,
    # which adds every cell voltage, is not seen in these logs.
    BMS_CELL_VOLTAGE_FAULT_EVENTS = {0x57: 'BMS Cell Overvoltage Fault Set'}

    # Gen3 BMS 0x4E soc_snapshot (logged while charging): the datasheet's
    # fields, (payload offset, struct type, name). Payload offset = the
    # datasheet's offset + 6 (the shared prefix). 95 bytes in all.
    BMS_SOC_SNAPSHOT_LENGTH = 95
    BMS_SOC_SNAPSHOT_FIELDS = (
        (6, 'int16', 'dis_cur_sensor0_ma'), (8, 'int16', 'dis_cur_sensor1_ma'),
        (10, 'int32', 'total_pack_dis_current_ma'), (14, 'int16', 'zero_a'),
        (16, 'int16', 'lowest_unloaded_cell_mv'), (18, 'int16', 'lowest_cell_oc_mv'),
        (20, 'int8', 'mean_pack_temp_c'), (21, 'uint8', 'soc_ocv_raw_pct'),
        (22, 'uint8', 'soc_ocv_filt_pct'), (23, 'uint8', 'soc_ref_pct'),
        (24, 'uint8', 'soc_blend_input_pct'), (25, 'uint8', 'soc_meas_vs_ideal_mah_pct'),
        (26, 'uint8', 'soc_meas_vs_ideal_mwh_pct'), (27, 'uint8', 'soc_est_vs_adj_mah_pct'),
        (28, 'uint8', 'soc_est_vs_adj_alt_pct'), (29, 'uint32', 'adj_pack_cap_mah'),
        (33, 'uint32', 'est_pack_cap_mah'), (37, 'uint32', 'adj_pack_cap_mwh'),
        (41, 'uint32', 'est_pack_cap_mwh'), (45, 'uint32', 'meas_disch_mah'),
        (49, 'uint32', 'est_disch_mah'), (53, 'uint32', 'meas_disch_mwh'),
        (57, 'uint32', 'est_disch_mwh'), (61, 'uint32', 'ideal_pack_cap_mah'),
        (65, 'uint32', 'ideal_pack_cap_mwh'), (69, 'int32', 'reserved_zero_a'),
        (73, 'int32', 'reserved_zero_b'), (77, 'uint32', 'reserved_zero_c'),
        (81, 'uint32', 'measured_cell_impedance_uohm'), (85, 'int16', 'estimated_cell_sag_mv'),
        (87, 'int16', 'measured_cell_sag_mv'), (89, 'int16', 'zero_b'),
        (91, 'int32', 'reserved_zero_d'),
    )

    # Gen3 BMS discharge overcurrent fault entries: (event, the datasheet's
    # fault code). 0x4F/0x53 set and clear DIS_OVERCUR (0x0C), 0x51/0x7B set
    # and clear SEV_DIS_OVERCUR (0x0D). 28 bytes: the shared prefix and the
    # datasheet's 22-byte record (BMS_OVERCURRENT_FIELDS, payload offset =
    # the datasheet's + 6).
    BMS_OVERCURRENT_EVENTS = {
        0x4f: 'BMS Discharge Overcurrent Fault Set',
        0x53: 'BMS Discharge Overcurrent Fault Cleared',
        0x51: 'BMS Severe Discharge Overcurrent Fault Set',
        0x7b: 'BMS Severe Discharge Overcurrent Fault Cleared',
    }
    BMS_OVERCURRENT_LENGTH = 28
    BMS_OVERCURRENT_FIELDS = (
        (6, 'int16', 'pack_current_min_a'), (8, 'int16', 'pack_current_max_a'),
        (10, 'int16', 'pack_current_avg_a'), (12, 'int16', 'cur_sensor0_mv'),
        (14, 'int16', 'cur_sensor1_mv'), (16, 'uint16', 'max_allowed_amps'),
        (18, 'uint16', 'oc_limit_1_a'), (20, 'uint16', 'oc_limit_2_a'),
        (22, 'uint16', 'oc_limit_3_a'), (24, 'int16', 'trigger_cell_mv'),
        (26, 'int8', 'min_cell_temp_c'), (27, 'int8', 'max_cell_temp_c'),
    )

    @classmethod
    def bms_overcurrent_fault(cls, message_type, x):
        """Gen3 BMS discharge overcurrent set and clear entries at 28 bytes
        (BMS_OVERCURRENT_EVENTS): the shared prefix and the datasheet's
        fields, each value as read, except fields in an erased tail
        (_withhold_erased_tail). Any other length, or a sub-second value above
        FST_SUBSECOND_MAX_US, falls back to the raw-hex report
        unhandled_entry_format() gives."""
        if len(x) != cls.BMS_OVERCURRENT_LENGTH:
            return cls.unhandled_entry_format(message_type, x)
        prefix = cls.fst_entry_prefix(x)
        if prefix['subsecond_us'] > cls.FST_SUBSECOND_MAX_US:
            return cls.unhandled_entry_format(message_type, x)
        structured_data = dict(prefix)
        for at, kind, name in cls.BMS_OVERCURRENT_FIELDS:
            structured_data[name] = BinaryTools.unpack(kind, x, at)
        cls._withhold_erased_tail(structured_data, x, cls.BMS_OVERCURRENT_FIELDS)
        sd = structured_data
        return {
            'event': cls.BMS_OVERCURRENT_EVENTS[message_type],
            # as for the Gen3 fault text: a fault set is an error, a cleared
            # fault has ended
            'log_level': cls.FAULT_STATE_LOG_LEVELS['cleared' if message_type in (0x53, 0x7b) else 'set'],
            'conditions': (f"I min/max/avg: {sd['pack_current_min_a']}/{sd['pack_current_max_a']}/"
                           f"{sd['pack_current_avg_a']} A, Allowed: {sd['max_allowed_amps']} A, "
                           f"Cell: {sd['trigger_cell_mv']} mV"),
            'structured_data': structured_data,
        }

    # Gen3 BMS power supply fault entries (the datasheet's power_supply,
    # fault code 0x08): 0x70 sets the fault, 0x71 clears it. 20 bytes: the
    # shared prefix and the datasheet's 14-byte record
    # (BMS_POWER_SUPPLY_FIELDS, payload offset = the datasheet's + 6).
    BMS_POWER_SUPPLY_EVENTS = {
        0x70: 'BMS Power Supply Fault Set',
        0x71: 'BMS Power Supply Fault Cleared',
    }
    BMS_POWER_SUPPLY_LENGTH = 20
    BMS_POWER_SUPPLY_FIELDS = (
        (6, 'int16', 'supply_12v_mv'), (8, 'int16', 'supply_12v_out_mv'),
        (10, 'uint8', 'supply_5v_good'), (11, 'int16', 'bmu_5v_mv'),
        (13, 'uint8', 'supply_3v3_good'), (14, 'int16', 'bmu_3v3_mv'),
        (16, 'int16', 'pack_9v_mv'), (18, 'int16', 'supply_5v_mv'),
    )

    @classmethod
    def bms_power_supply_fault(cls, message_type, x):
        """Gen3 BMS power supply fault set and clear entries at 20 bytes
        (BMS_POWER_SUPPLY_EVENTS): the shared prefix and the datasheet's
        fields, each value as read, except fields in an erased tail
        (_withhold_erased_tail). Any other length, or a sub-second value above
        FST_SUBSECOND_MAX_US, falls back to the raw-hex report
        unhandled_entry_format() gives."""
        if len(x) != cls.BMS_POWER_SUPPLY_LENGTH:
            return cls.unhandled_entry_format(message_type, x)
        prefix = cls.fst_entry_prefix(x)
        if prefix['subsecond_us'] > cls.FST_SUBSECOND_MAX_US:
            return cls.unhandled_entry_format(message_type, x)
        structured_data = dict(prefix)
        for at, kind, name in cls.BMS_POWER_SUPPLY_FIELDS:
            structured_data[name] = BinaryTools.unpack(kind, x, at)
        cls._withhold_erased_tail(structured_data, x, cls.BMS_POWER_SUPPLY_FIELDS)
        sd = structured_data
        return {
            'event': cls.BMS_POWER_SUPPLY_EVENTS[message_type],
            # as for the Gen3 fault text: a fault set is an error, a cleared
            # fault has ended
            'log_level': cls.FAULT_STATE_LOG_LEVELS['cleared' if message_type == 0x71 else 'set'],
            'conditions': (f"12V: {sd['supply_12v_mv']} mV, 12V out: {sd['supply_12v_out_mv']} mV, "
                           f"BMU 5V: {sd['bmu_5v_mv']} mV, BMU 3.3V: {sd['bmu_3v3_mv']} mV, "
                           f"Pack 9V: {sd['pack_9v_mv']} mV, Pack 5V: {sd['supply_5v_mv']} mV"),
            'structured_data': structured_data,
        }

    # A record whose last bytes are a run of at least this many 0xFF was cut
    # short: the run is erased flash, not values.
    ERASED_TAIL_MIN = 8
    FIELD_SIZES = {'int8': 1, 'uint8': 1, 'int16': 2, 'uint16': 2, 'int32': 4, 'uint32': 4}

    @classmethod
    def _withhold_erased_tail(cls, structured_data, x, fields):
        """Withhold each of fields ((offset, struct type, name), ...) with a
        byte in a trailing run of at least ERASED_TAIL_MIN 0xFF bytes."""
        run = len(x) - len(bytes(x).rstrip(b'\xff'))
        if run < cls.ERASED_TAIL_MIN:
            return
        first = len(x) - run
        names = [name for at, kind, name in fields if at + cls.FIELD_SIZES[kind] > first]
        cls._withhold_payload_fields(structured_data, names)

    @classmethod
    def bms_soc_snapshot(cls, x):
        """Gen3 BMS 0x4E soc_snapshot at 95 bytes: the shared 6-byte prefix
        and the datasheet's 89-byte record (BMS_SOC_SNAPSHOT_FIELDS), each
        value as read, except fields in an erased tail
        (_withhold_erased_tail). Any other length, or a sub-second value above
        FST_SUBSECOND_MAX_US, falls back to the raw-hex report
        unhandled_entry_format() gives."""
        if len(x) != cls.BMS_SOC_SNAPSHOT_LENGTH:
            return cls.unhandled_entry_format(0x4e, x)
        prefix = cls.fst_entry_prefix(x)
        if prefix['subsecond_us'] > cls.FST_SUBSECOND_MAX_US:
            return cls.unhandled_entry_format(0x4e, x)
        structured_data = dict(prefix)
        for at, kind, name in cls.BMS_SOC_SNAPSHOT_FIELDS:
            structured_data[name] = BinaryTools.unpack(kind, x, at)
        cls._withhold_erased_tail(structured_data, x, cls.BMS_SOC_SNAPSHOT_FIELDS)
        sd = structured_data
        return {
            'event': 'BMS SOC Snapshot',
            'conditions': (f"SOC:{sd['soc_est_vs_adj_mah_pct']}%, OCV SOC:{sd['soc_ocv_filt_pct']}%, "
                           f"Cap:{sd['adj_pack_cap_mah']}mAh, Temp:{sd['mean_pack_temp_c']}C"),
            'structured_data': structured_data,
        }

    @classmethod
    def bms_cell_voltage_fault(cls, message_type, x):
        """Gen3 BMS cell voltage fault set entry at 13 bytes (see
        BMS_CELL_VOLTAGE_FAULT_EVENTS). Any other length, or a sub-second
        value above FST_SUBSECOND_MAX_US, falls back to the raw-hex report
        unhandled_entry_format() gives."""
        if len(x) != 13:
            return cls.unhandled_entry_format(message_type, x)
        prefix = cls.fst_entry_prefix(x)
        if prefix['subsecond_us'] > cls.FST_SUBSECOND_MAX_US:
            return cls.unhandled_entry_format(message_type, x)
        cell_mv = BinaryTools.unpack('int16', x, 6)
        index = BinaryTools.unpack('uint8', x, 8)
        pack_mv = BinaryTools.unpack('int32', x, 9)
        structured_data = dict(prefix)
        structured_data.update({
            'trigger_cell_mv': cell_mv,
            'trigger_cell_index': None if index == 0xff else index,
            'pack_voltage_mv': pack_mv,
        })
        cell = 'n/a' if index == 0xff else index
        return {
            'event': cls.BMS_CELL_VOLTAGE_FAULT_EVENTS[message_type],
            'conditions': f"Cell {cell}: {cell_mv} mV, Pack: {pack_mv / 1000.0:.3f} V",
            'structured_data': structured_data,
        }

    @classmethod
    def queue_full(cls, x):
        """Type 0x4F - FreeRTOS queue-full report (24 bytes): the shared
        6-byte prefix, a 10-byte NUL-padded ASCII queue name, then two
        little-endian u32 values.

        Eleven queue names occur in the FST/Gen3 file set (CAN1txQ, CAN2txQ,
        logQ, CAN1RxQ, CAN0RxQ, uarttxQ, dashQ, uartrxQ, pduQ, CAN2RxQ,
        lssQ); the name is not restricted to that list. The first u32 is a
        near-constant per queue name (8 for logQ, 6 for dashQ, 16 for CAN2txQ
        and so on, with a few exceptions), which reads like the queue's
        capacity; the second varies from 1 to 20,283 and is not monotonic.
        Neither is confirmed, so both are exposed under neutral names.
        See analysis/issue16_entry_types.md and analysis/fst_part1_decoders.md.

        Any payload that is not exactly 24 bytes, or whose name field is not
        NUL-padded printable ASCII, or whose sub-second value is above
        FST_SUBSECOND_MAX_US, falls back to the raw-hex report
        unhandled_entry_format() already gives this type.
        """
        if len(x) != 24:
            return cls.unhandled_entry_format(0x4f, x)

        name_text = bytes(x[6:16]).rstrip(b'\x00')
        if not name_text or not all(32 <= c < 127 for c in name_text):
            return cls.unhandled_entry_format(0x4f, x)
        queue_name = name_text.decode('ascii')

        prefix = cls.fst_entry_prefix(x)
        if prefix['subsecond_us'] > cls.FST_SUBSECOND_MAX_US:
            return cls.unhandled_entry_format(0x4f, x)

        structured_data = dict(prefix)
        structured_data['queue_name'] = queue_name
        structured_data['value_a'] = BinaryTools.unpack('uint32', x, 16)
        structured_data['value_b'] = BinaryTools.unpack('uint32', x, 20)

        return {
            'event': 'Queue Full',
            'conditions': (f"Queue {queue_name}: a={structured_data['value_a']}, "
                           f"b={structured_data['value_b']}"),
            'structured_data': structured_data
        }

    # Entry type 0x49: charging state, written with every CHRG-state
    # telemetry entry. One fixed 31-byte payload: the shared 6-byte prefix
    # (fst_entry_prefix), then (offsets from payload byte 6, field names after
    # John Myers' (atomicdog) Gen3 log format datasheet):
    #   0x00 u32 charging target, mV (117,600; 117,400 at rev 6-11)
    #   0x04 u16 not decoded: the datasheet's EVSE pilot current; values run
    #        to 157 and rarely equal the allowed current, so not established
    #   0x06 u8  owner's charge target, % SOC; 127 means no limit
    #   0x07 u16 not decoded: the datasheet's total charger output current;
    #        it is about 0.4-0.5 of the charge current in most entries, on
    #        one-charger bikes too, so what it measures is not established
    #   0x09 s32 charge current, A (mA when written under rev 15 or earlier)
    #   0x0D u8  EVSE disconnect flags, 0 = connected
    #   0x0E u8  scheduled charging enabled (0/1)
    #   0x0F 4 x u8 charge schedule in 30-minute slots: window A duration,
    #        window A start, window B duration, window B start. Window A
    #        holds the charger in WAIT, window B is when charging starts. It
    #        is logged with scheduling off too. Only from rev 13: at rev 6-11
    #        these bytes are not slot values (up to 178).
    #   0x13 u8  charging enabled (0/1)
    #   0x14 u8  EVSE allowed current, A
    #   0x15 u32 hard charge target, mV, 0 = disabled
    CHARGING_STATE_LEN = 31
    CHARGING_TARGET_NO_LIMIT = 127
    CHARGING_SCHEDULE_MIN_REV = 13
    CHARGING_SCHEDULE_SLOT_MIN = 30

    @classmethod
    def charging_state(cls, x, firmware=None, timestamp=None):
        """Type 0x49 - charging state (31 bytes), see the comment above.

        The charge current and the schedule windows depend on the MBB
        firmware revision the entry was written under (firmware.rev_at); with
        no firmware context they are None here and Gen3TelemetryFirmware.
        redecode fills them in. A payload that is not 31 bytes, or whose
        sub-second value is out of range, falls back to the raw-hex report."""
        if len(x) != cls.CHARGING_STATE_LEN:
            return cls.unhandled_entry_format(0x49, x)
        prefix = cls.fst_entry_prefix(x)
        if prefix['subsecond_us'] > cls.FST_SUBSECOND_MAX_US:
            return cls.unhandled_entry_format(0x49, x)
        rev = firmware.rev_at(timestamp) if firmware is not None and timestamp is not None else None
        rev = rev if isinstance(rev, int) else None
        p = x[6:]

        def flag(value):
            return None if value not in (0, 1) else bool(value)

        target = p[6]
        current = BinaryTools.unpack('int32', p, 0x09)
        hard = BinaryTools.unpack('uint32', p, 0x15)
        structured_data = dict(prefix)
        structured_data.update({
            'charging_target_mv': BinaryTools.unpack('uint32', p, 0x00),
            'charge_target_pct': None if target == cls.CHARGING_TARGET_NO_LIMIT or target > 100 else target,
            'charge_current_a': None if rev is None else
                (current / 1000.0 if rev <= cls.CHARGER_CURRENT_MA_MAX_REV else float(current)),
            'evse_disconnect_flags': p[0x0D],
            'schedule_charge_enabled': flag(p[0x0E]),
        })
        slots = p[0x0F:0x13]
        windows = rev is not None and rev >= cls.CHARGING_SCHEDULE_MIN_REV \
            and slots[0] <= 48 and slots[1] < 48 and slots[2] <= 48 and slots[3] < 48
        for i, name in enumerate(('schedule_window_a_duration_min', 'schedule_window_a_start_min',
                                  'schedule_window_b_duration_min', 'schedule_window_b_start_min')):
            structured_data[name] = slots[i] * cls.CHARGING_SCHEDULE_SLOT_MIN if windows else None
        structured_data.update({
            'charging_enabled': flag(p[0x13]),
            'evse_allowed_current_a': p[0x14],
            'hard_charge_target_mv': None if hard == 0 else hard,
            'raw_hex': bytes(x).hex(),
        })
        sd = structured_data
        conditions = 'Target:%s, I:%s, Vtarget:%.1fV, Schedule:%s' % (
            'none' if sd['charge_target_pct'] is None else '%d%%' % sd['charge_target_pct'],
            'n/a' if sd['charge_current_a'] is None else '%gA' % sd['charge_current_a'],
            sd['charging_target_mv'] / 1000.0,
            'on' if sd['schedule_charge_enabled'] else 'off')
        # a periodic record, like the 0x48 and 0x51-0x53 telemetry, not a state change
        return {'event': 'Charging State', 'conditions': conditions, 'structured_data': structured_data, 'log_level': 'INFO'}

    # Entry type 0x4E: FST/Gen3 firmware build info, the same role as the
    # classic MBB's already-decoded type 0x32 (Gen2.firmware_build_info):
    # a build date/time string followed by a flash bank identifier
    # ("banka"/"bankb", the same two literal values 0x32 and the firmware
    # image strings in analysis/mbb_firmware_strings.md use). Payloads are
    # 60 bytes (with a trailing build identifier after the bank field) or
    # 58 bytes (without it) - never confirmed to occur past those, so both
    # are gated exactly. Layout: the shared 6-byte prefix (see
    # fst_entry_prefix), the previous and the new firmware revision as u16
    # LE at 6-7 and 8-9 (the datasheet's firmware_updated record; equal
    # when the entry is not an update; Gen3TelemetryFirmware reads them),
    # then a NUL-terminated ASCII date string starting at offset
    # 10, in one of two formats seen (older C-style "Sep 20 2019
    # 16:26:26", newer "2021-11-08_134947"), then zero padding, then
    # "banka" or "bankb" (NUL-terminated), then - on the 60-byte form only
    # - a short hex-shaped build identifier (NUL-terminated). Confirmed at
    # full population scale: every one of 41 real MBB entries (37 of 60
    # bytes, 4 of 58) parses a date and finds a bank string; of 1,030 raw
    # entries of this type across the whole file set (most of them
    # marker-corrupted noise in the 131,328-byte BMS page format, the same
    # class of artifact analysis/issue16_entry_types.md documents for
    # 0x4B-0x4D), exactly these same 41 pass every gate below and 0 others
    # do - the gates are self-identifying, no log_type check needed.
    # analysis/fst_legacy_correlation.md.
    GEN3_BUILD_DATE_FORMATS = ('%b %d %Y %H:%M:%S', '%Y-%m-%d_%H%M%S')
    GEN3_BUILD_BANK_RE = re.compile(rb'bank[ab]\x00')

    @classmethod
    def gen3_firmware_build_info(cls, x):
        if len(x) not in cls.GEN3_FIRMWARE_BUILD_INFO_LENGTHS:
            return cls.unhandled_entry_format(0x4e, x)

        prefix = cls.fst_entry_prefix(x)
        if prefix['subsecond_us'] > cls.FST_SUBSECOND_MAX_US:
            return cls.unhandled_entry_format(0x4e, x)

        date_end = x.find(b'\x00', 10)
        if date_end == -1 or date_end == 10:
            return cls.unhandled_entry_format(0x4e, x)
        try:
            date_str = bytes(x[10:date_end]).decode('ascii')
        except UnicodeDecodeError:
            return cls.unhandled_entry_format(0x4e, x)

        build_time = None
        for fmt in cls.GEN3_BUILD_DATE_FORMATS:
            try:
                build_time = datetime.strptime(date_str, fmt)
                break
            except ValueError:
                continue
        if build_time is None:
            return cls.unhandled_entry_format(0x4e, x)

        match = cls.GEN3_BUILD_BANK_RE.search(bytes(x[date_end:]))
        if not match:
            return cls.unhandled_entry_format(0x4e, x)
        bank_start = date_end + match.start()
        flash_bank = bytes(x[bank_start:bank_start + 5]).decode('ascii')

        structured_data = dict(prefix)
        structured_data['build_date'] = build_time.strftime(ZERO_TIME_FORMAT)
        structured_data['flash_bank'] = flash_bank
        after_bank = bytes(x[bank_start + 6:])
        build_id_raw = after_bank.split(b'\x00')[0]
        if build_id_raw and all(32 <= c < 127 for c in build_id_raw):
            structured_data['build_id'] = build_id_raw.decode('ascii')
        structured_data['raw_hex'] = bytes(x).hex()

        conditions = f"Built {structured_data['build_date']}, {flash_bank}"
        if 'build_id' in structured_data:
            conditions += f", {structured_data['build_id']}"

        return {
            'event': 'Firmware Build Info',
            'conditions': conditions,
            'structured_data': structured_data
        }

    # Entry types 0x4B/0x4C/0x4D: one record family, three sizes. A telemetry
    # sub-block widens by exactly 4 bytes per tier, and a 4-byte null-padded
    # ASCII state tag sits at a fixed offset relative to the end of that
    # block. Layout and evidence: analysis/atomicdog_family_decode.md;
    # full-population confirmation: analysis/fst_part1_decoders.md.
    # message_type -> (tier name, exact payload length, state tag offset)
    STATE_SNAPSHOT_TIERS = {
        0x4b: ('small', 46, 35),
        0x4c: ('medium', 77, 39),
        0x4d: ('large', 89, 43),
    }
    STATE_SNAPSHOT_TAGS = frozenset(
        ['RUN', 'PWSU', 'CHRG', 'WAIT', 'STOP', 'HIB', 'WAKE', 'FWUP', 'STRT'])
    # The block before and after the tag, at the offsets of John Myers'
    # (atomicdog) Gen3 datasheet (periodic_small / periodic_medium /
    # periodic_large, which this file set writes on MBB firmware rev 6-17),
    # each field checked in analysis/gen3_mbb_partials.md section 4:
    #   dcv    s32 LE mV - DC bus voltage (multiples of 100 mV)
    #   rpm    s32 LE - motor RPM
    #   soc    u8 % - state of charge
    #   pv     u32 LE mV - pack voltage
    #   pi     s32 LE mA - battery current (negative while charging)
    #   speed  s32 LE mm/h - speed (multiples of 56,250 mm/h)
    #   amb    s32 LE C - ambient temperature, plain C on this firmware
    #   t1/t2  s32 LE C - motor / inverter temperature
    #   bh/bl  s32 LE C - pack warmest / coldest temperature
    #   mods   u8 - BMS modules on CAN
    #   range  u16 LE km - estimated range, plain km on this firmware (not
    #       the km x 100 of 0x52/0x53); None when it reads 0, which happens
    #       only when the BMS is not reporting or just after wake, never in
    #       RUN. Km per percent of SOC matches the same bike's later 0x52/0x53
    #       range in 4 of 5 bikes, falls as Wh/km rises (in 17 of 18 files),
    #       and times Wh/km gives a usable pack of about 11.7 kWh (median);
    #       miles would imply about 19 kWh (analysis/gen3_mbb_d3c.md).
    #   odo    u8, 0x4C/0x4D only - odometer low byte, counting 0.1 km and
    #       wrapping at 25.6 km; kept as the count read. Between two entries
    #       of one ride its change matches the distance integrated from speed
    #       (median ratio 0.99 to 1.00 over 2 to 25 km, 2,197 pairs) and it
    #       is unchanged in 1,037 of 1,039 pairs with no movement.
    #   err    u8 at 6 (all tiers) - error_flags, the datasheet's
    #       error flag (1 = reads failed), kept as read. Only 0 and 1 occur.
    #       It is 1 exactly when the status byte (0x4B 10, 0x4C 14, 0x4D 18)
    #       is nonzero (6,043 of 6,043), and in 6,041 of 6,043 exactly when
    #       the DC bus voltage or the pack voltage reads 0, i.e. when the
    #       controller or the BMS is not reporting.
    # The controller fields (dcv, rpm, t1, t2) are None when the DC bus
    # voltage reads 0: then the controller is not reporting (the record's
    # status bit 1 is set exactly then, and the motor and inverter
    # temperatures read 0, in every entry measured). The pack voltage and
    # current are None when the pack voltage reads 0, which happens only
    # in entries whose first byte flags failed reads.
    # message_type -> {field: payload offset}
    STATE_SNAPSHOT_FIELDS = {
        0x4b: {'err': 6, 'dcv': 14, 'rpm': 22, 'soc': 26, 'pv': 27, 'pi': 31, 'speed': 40, 'range': 44},
        0x4c: {'err': 6, 'dcv': 18, 'rpm': 26, 'soc': 30, 'pv': 31, 'pi': 35, 'speed': 44, 'range': 48,
               'amb': 54, 't1': 58, 't2': 62, 'bh': 66, 'bl': 70, 'mods': 74, 'odo': 76},
        0x4d: {'err': 6, 'dcv': 22, 'rpm': 30, 'soc': 34, 'pv': 35, 'pi': 39, 'speed': 48, 'range': 52,
               'amb': 58, 't1': 62, 't2': 66, 'bh': 70, 'bl': 74, 'odo': 80},
    }
    STATE_SNAPSHOT_TEMPERATURES = (
        ('amb', 'ambient_temperature_c'), ('t1', 'motor_temp_c'), ('t2', 'inverter_temp_c'),
        ('bh', 'pack_temperature_warmest_c'), ('bl', 'pack_temperature_coldest_c'),
    )

    @classmethod
    def state_snapshot_fields(cls, message_type, x):
        """The decoded block of one accepted 0x4B/0x4C/0x4D MBB snapshot
        (see STATE_SNAPSHOT_FIELDS). Returns (structured_data updates,
        conditions fragment)."""
        o = cls.STATE_SNAPSHOT_FIELDS[message_type]
        dcv = BinaryTools.unpack('int32', x, o['dcv'])
        controller = dcv != 0
        pv = BinaryTools.unpack('uint32', x, o['pv'])
        speed = BinaryTools.unpack('int32', x, o['speed'])
        range_km = BinaryTools.unpack('uint16', x, o['range'])
        out = {
            'error_flags': BinaryTools.unpack('uint8', x, o['err']),
            'state_of_charge_percent': BinaryTools.unpack('uint8', x, o['soc']),
            'pack_voltage_volts': pv / 1000.0 if pv else None,
            'battery_current_amps': BinaryTools.unpack('int32', x, o['pi']) / 1000.0 if pv else None,
            'dc_bus_voltage_volts': dcv / 1000.0 if controller else None,
            'motor_rpm': BinaryTools.unpack('int32', x, o['rpm']) if controller else None,
            'speed_kmh': speed / cls.TELEMETRY_SPEED_MM_PER_KM if speed >= 0 else None,
            'range_km': range_km or None,
        }
        for key, name in cls.STATE_SNAPSHOT_TEMPERATURES:
            if key in o:
                if key in ('t1', 't2') and not controller:
                    out[name] = None
                else:
                    out[name] = cls.telemetry_temperature(x, o[key], 128)
        if 'mods' in o:
            out['num_can_modules'] = BinaryTools.unpack('uint8', x, o['mods'])
        if 'odo' in o:
            out['odometer_low_byte'] = BinaryTools.unpack('uint8', x, o['odo'])

        def text(value, fmt):
            return 'n/a' if value is None else format(value, fmt)
        conditions = (f"SOC:{out['state_of_charge_percent']}%, "
                      f"Vpack:{text(out['pack_voltage_volts'], '.3f')}V, "
                      f"I:{text(out['battery_current_amps'], '.3f')}A, "
                      f"speed:{text(out['speed_kmh'], '.1f')}km/h, "
                      f"range:{text(out['range_km'], 'd')}km")
        return out, conditions

    @classmethod
    def state_snapshot(cls, message_type, x):
        """Types 0x4B/0x4C/0x4D - state-tagged snapshot (46/77/89 bytes).

        Decodes the tier (implied by the type), the state tag, the shared
        6-byte prefix and the block in STATE_SNAPSHOT_FIELDS. Every other
        byte is unidentified and is kept as-is in raw_hex rather than
        guessed at. Anything that is not exactly the expected length, or
        whose tag is not one of the nine known values, falls back to the
        raw-hex report unhandled_entry_format() already gives these types.
        """
        tier, length, tag_offset = cls.STATE_SNAPSHOT_TIERS[message_type]
        if len(x) != length:
            return cls.unhandled_entry_format(message_type, x)

        tag_bytes = bytes(x[tag_offset:tag_offset + 4])
        state = tag_bytes.rstrip(b'\x00').decode('ascii', errors='replace')
        if state not in cls.STATE_SNAPSHOT_TAGS or tag_bytes != state.encode('ascii').ljust(4, b'\x00'):
            return cls.unhandled_entry_format(message_type, x)

        prefix = cls.fst_entry_prefix(x)
        if prefix['subsecond_us'] > cls.FST_SUBSECOND_MAX_US:
            return cls.unhandled_entry_format(message_type, x)

        structured_data = {
            'snapshot_tier': tier,
            'state': state,
        }
        structured_data.update(prefix)
        fields, field_conditions = cls.state_snapshot_fields(message_type, x)
        structured_data.update(fields)
        structured_data['raw_hex'] = bytes(x).hex()

        return {
            'event': 'State Snapshot',
            'conditions': f'State: {state}, tier: {tier}, {field_conditions}',
            'structured_data': structured_data
        }

    # Entry types 0x4B/0x4C/0x4D, BMS side: a second, unrelated record family
    # that shares these three type codes with the MBB-side "State Snapshot"
    # family above but is a different layout entirely (different lengths,
    # no state tag, no ASCII vocabulary anywhere - confirmed in
    # analysis/bms_fst_type_family_recheck.md). This layout was reversed
    # from an external, unverified lead (zerologs.bike) and confirmed at
    # full population scale before being implemented here - see
    # analysis/bms_fst_offset_shift_test.md for the full derivation and
    # every plausibility check.
    #
    # One cell-telemetry field block, following the shared 6-byte FST
    # prefix (fst_entry_prefix) and one further, still-unidentified byte,
    # whose start shifts by exactly 4 bytes per tier:
    #   +0   u16 LE  low cell voltage, mV
    #   +2   u16 LE  unloaded (open-circuit) low cell voltage, mV - only
    #                populated while the pack is at rest; reads 0 otherwise
    #   +4   u16 LE  high cell voltage, mV
    #   +6   u8      state of charge, 0-100%
    #   +7   i32 LE  battery current, mA (negative = charging)
    #  +25   u24 LE  pack voltage, mV
    #
    # A byte at +30 was previously read as BMS temperature; dropped
    # 2026-09-24 (analysis/bms_fst_offset_shift_test.md correction section)
    # - the external source that suggested it retracted the reading and no
    # independent confirmation could be found in this file set. The byte
    # stays in raw_hex, undecoded.
    # message_type -> (block shift, valid payload lengths for this tier)
    BMS_CELL_TELEMETRY_TIERS = {
        0x4b: (0, (43, 45)),
        0x4c: (4, (61, 63)),
        0x4d: (8, (69, 71)),
    }
    BMS_CELL_TELEMETRY_FIELD_BASE = 14  # x-offset of the block's first byte for 0x4B
    # Short variants written by BMS firmware 8, 9 and 11 (131,200-byte files):
    # (message_type, length) -> how many leading bytes line up with the full
    # record. Those bytes decode with the full record's fields; the record
    # stops before the pack voltage, so there is none to show, and any bytes
    # past the aligned head stay undecoded (analysis/gen3_declined.md).
    # The 0x4C and 0x4D variants line up only through the report mode byte;
    # their tails (from the full record's pack voltage on) cannot be placed
    # and stay in raw_hex, including the bytes that may be cell temperatures.
    BMS_CELL_TELEMETRY_SHORT = {(0x4b, 39): 39, (0x4c, 55): 43, (0x4d, 63): 47}

    # --- BMS-side fields beyond the cell-voltage block (analysis/bms_fields_and_text_events.md).
    # Offsets below are payload offsets of the 0x4B shape; 0x4C adds 4 and 0x4D
    # adds 8 (the same tier shift as BMS_CELL_TELEMETRY_TIERS), except where a
    # table gives absolute offsets. Every byte-valued field reads 0xF0 / 0xFF
    # as "no data" (None); those two values mark placeholder records, and the
    # BMS temperature byte is only ever seen in the 0-80 range otherwise.
    BMS_SENTINEL_BYTES = (0xf0, 0xff)
    # (message_type, payload length) -> (coldest cell C, hottest cell C), absolute offsets.
    # Confirmed against the paired MBB pack_temperature_coldest/warmest (within
    # 1 C in 83-87% / 86-87% of joined entries; hottest >= coldest in 99%).
    BMS_CELL_TEMPERATURE_OFFSETS = {
        (0x4c, 61): (47, 48), (0x4c, 63): (49, 50),
        (0x4d, 69): (51, 52), (0x4d, 71): (53, 54),
    }
    # (message_type, payload length) -> (adj_pack_cap_mah, est_pack_cap_mah)
    # u32 LE, mAh, absolute offsets, as the datasheet reads them. 0x4C has
    # adj_pack_cap_mah only. Evidence for 0x4C: within 500 mAh of the nearest
    # 0x4D value in 5,095 of 5,193 records, and of the BMS's own CapEst text
    # line in 374 of 374.
    BMS_CAPACITY_OFFSETS = {(0x4c, 61): (54,), (0x4c, 63): (56,), (0x4d, 69): (58, 65), (0x4d, 71): (60, 67)}
    # A capacity no pack can have is not a reading: real values reach
    # 185,023 mAh (the largest packs about 181,000), and the values over this
    # bound start at 262,144 mAh, all of them other data or fill in the
    # capacity bytes (0xf0f0f0f0 and 0xffffffff included).
    BMS_CAPACITY_MAX_MAH = 200000
    # (message_type, payload length) -> u16 LE charge current limit, A, absolute offset.
    BMS_CHARGE_LIMIT_OFFSETS = {
        (0x4c, 61): 52, (0x4c, 63): 54, (0x4d, 69): 56, (0x4d, 71): 58,
    }
    BMS_U16_SENTINELS = frozenset([0xf0f0, 0xf0ff, 0xfff0, 0xffff])
    # (message_type, payload length) -> offset of the lowest cell index; the
    # highest cell index is the next byte. Long variants only (the datasheet's
    # lowest_cell_index / highest_cell_index, 0-27, 0xFF unavailable). Evidence
    # (analysis/gen3_bms_d4.md section 5.1): 0-27 in all 55,153 clean records
    # of 28-cell packs, distinct outside 0/0 in 54,883 of 54,892, the same
    # dominant low cell across files of one BMS in 110 of 113 file pairs (6.1%
    # for different BMSs), and equal to the indices in the BMS's own 0x79/0x7A
    # cell-imbalance and 0x84 records wherever both are computed. Both 0 is
    # kept as read (mostly with the open-circuit voltage 0: inferred "not
    # computed").
    BMS_CELL_INDEX_OFFSETS = {(0x4b, 45): 43, (0x4c, 63): 47, (0x4d, 71): 51}
    # (message_type, payload length) -> s16 LE cell imbalance, mV (the
    # datasheet's cell_imbalance_mv, highest minus lowest cell). Evidence
    # (analysis/gen3_bms_d4.md section 5.2): equal to the decoded high cell
    # minus the decoded low cell in 21,605 of 21,655 clean records, 99.6% or
    # more in every layout and firmware revision. The 0x4C/63 and 0x4D/71
    # high bytes were declared reserved before (always 0: the imbalance never
    # reached 256 mV in a clean record).
    BMS_IMBALANCE_OFFSETS = {(0x4c, 61): 59, (0x4c, 63): 61, (0x4d, 69): 63, (0x4d, 71): 65}
    # (message_type, payload length) -> u16 LE discharge current limit, A (the
    # datasheet's max_disch_amps, the word before the charge limit). Evidence
    # (analysis/gen3_bms_d4.md section 5.3): discharge current at or below it
    # in 4,626 of 4,630 clean discharging records; it falls with cold cells
    # (MY19 BMS median 1,280 A at 30 C and up, 184 A at -5 C) and low SOC
    # (48 A below 10%), and at rest it is ten times the charge limit.
    BMS_DISCHARGE_LIMIT_OFFSETS = {(0x4c, 61): 50, (0x4c, 63): 52, (0x4d, 69): 54, (0x4d, 71): 56}
    # (message_type, payload length) -> u8 soc_meas_disch_pct, the datasheet's
    # SOC from measured discharge against the ideal capacity: 100 minus a
    # coulomb count over the ideal capacity that counts only at 5 A or more,
    # is floored at 0, returns to 100 at a full charge and is never pulled
    # toward the voltage-based SOC. Within a ride it falls point for point
    # with the SOC on the MY22 BMU (drop ratio median 1.00) and at about 0.8
    # of the SOC's rate on the MY19 BMS, usually from a higher start; it
    # reads 100 at a full charge. A value over 100 is not a reading.
    BMS_SOC_MEAS_DISCH_OFFSETS = {(0x4c, 61): 49, (0x4c, 63): 51, (0x4d, 69): 53, (0x4d, 71): 55}

    # bms_state values, the datasheet's names (the same names the bike's own
    # "Entering ZERO_BMS_STATE_..." text uses).
    BMS_STATE_NAMES = ('STARTUP', 'IDLE', 'HIBERNATE', 'STANDBY', 'UNLOCK', 'PRECHARGE',
                       'PRECHARGE_COMPLETE', 'OPERATIONAL', 'FAULT', 'IDLE_TIMEOUT')

    # bms_faults bits, the datasheet's meanings. Bit 7 differs by firmware
    # family: it shows as 'bit 7' when decoded and is named after the walk by
    # the log header's BMS firmware (name_bms_fault_bit_7).
    BMS_FAULT_BITS = (
        (0x01, 'Logging'), (0x02, 'Precharge'), (0x04, 'Contactor'), (0x08, 'Charge'),
        (0x10, 'Discharge'), (0x20, 'Current sensor'), (0x40, 'Temperature sensor'),
        (0x80, 'bit 7'),
    )
    BMS_FAULT_BIT_7_BMU = 'Temperature sensor alert'
    BMS_FAULT_BIT_7_MY19 = 'Power supply'

    @staticmethod
    def _pack_voltage_unreadable(value):
        """Byte 1 of sensor_read_failures (0x4B payload 11, 0x4D payload 19):
        bit 10 of the word, 4 in this byte, is the datasheet's
        "pack_voltage_mv unreadable". Clean records hold only 0 or 4 here (4
        with the pack voltage 0); any other value is not a reading of it."""
        return {0: False, 4: True}.get(value)

    # The datasheet's pack_io_control_flags bit names, per firmware: the BMU
    # (fw_part 75-08274 and 75-08384, every revision) and the MY19 BMS
    # (75-08156): revisions 16 to 26 and 28 use the full map; revisions 1 to
    # 15 name bits 0-25 the same way and leave bits 26 and 27 unnamed (the
    # datasheet: bit 26 always set, bit 27 clear, meanings not mapped).
    # Revision 0 (not a revision) and 27 (not seen) are not mapped.
    PACK_IO_CONTROL_BITS_BMU = (
        'Cell measurements requested', 'Cell measurements applied', 'Read UV/OV thresholds (one-shot)',
        'Threshold read sent', 'Pack ADC measurements requested', 'Pack ADC measurements applied',
        'Write OV threshold (one-shot)', 'OV threshold written', 'Write UV threshold (one-shot)',
        'UV threshold written', 'Balancing requested', 'Balancing applied', 'Precharge enable requested',
        'Precharge enable applied', 'Precharge on requested', 'Precharge on applied', 'Contactor close requested',
        'Contactor close applied', 'Contactor close latched', '9 V / 5 V supply on', '9 V / 5 V supply applied',
        'Low-power B+ (LPBP) on', 'LPBP applied', 'LPBP output on', 'LPBP output applied',
    )
    PACK_IO_CONTROL_BITS_MY19 = (
        'Measurement requested', 'Measurement cancelled', 'Measurement active', 'Measurement supply on',
        'Measurement supply settled', 'Supplies held on', 'Second measurement stage on', 'Second stage settled',
        'Fuse-voltage sense on', 'Fuse-voltage sense settled', 'Precharge requested', 'Precharge output on',
        'Bus voltage >= 90% of pack voltage', 'Bus voltage >= 85% of pack voltage', 'Contactor close requested',
        'Contactor closed (driven)', 'Contactor closed on previous pass', 'Contactor feedback closed',
        'Pack manager running', 'Balancing on', 'Balancing stop pending', 'Read thresholds (one-shot)',
        'Write threshold A (one-shot)', 'Write threshold B (one-shot)', 'Write balance mask (one-shot)',
        'Second stage settled >= 2 s', 'Current sensors zero-offset calibrated', 'Cell monitor configured',
    )
    PACK_IO_CONTROL_BMU_PARTS = ('75-08274', '75-08384')
    PACK_IO_CONTROL_MY19_PART = '75-08156'
    PACK_IO_CONTROL_MY19_REVS = tuple(range(16, 27)) + (28,)
    PACK_IO_CONTROL_MY19_EARLY_REVS = tuple(range(1, 16))

    # Firmware package (build number, commit hash) -> revision, by BMS
    # firmware part, from the FST/Gen3 BMS log headers that give a non-zero
    # revision: every package seen, each with one revision per part. Some
    # MY19 downloads read revision 0 because their header does not carry the
    # real one; the build and commit next to it still name the package.
    FST_BMS_PACKAGE_REVS = {
        '75-08156': {
            (4, 'ed2c999762'): 28, (5, '39e9c5ea1'): 26, (13, '334086185'): 26, (241, 'f5b2d53'): 8,
            (246, 'ec308ff'): 9, (268, 'd732764'): 11, (290, 'a601fb5'): 13, (294, '1da02c1'): 14,
            (307, 'ef400aa3'): 15, (318, '52957a8'): 16, (336, '57ad49c'): 17, (357, '7fc7d5d'): 18,
            (374, 'cf7f043'): 19, (375, '60d3ee9'): 19, (462, '9bc4a646'): 20, (464, 'dccbf250'): 21,
            (473, 'a9e098bb'): 22, (475, 'e6a39a3f'): 23, (794, '04b5d6f7'): 24, (825, '3b2bcb0c7'): 25,
            (840, '2bd227f81'): 26, (841, 'aae8e417c'): 26, (867, 'c98fd076e'): 26, (869, 'f63cbdbda'): 26,
        },
        '75-08274': {
            (4, 'ed2c999762'): 22, (5, '39e9c5ea1'): 17, (13, '334086185'): 18, (14, '963104440'): 19,
            (18, '5f6129030'): 20, (638, 'fac5cd07'): 8, (674, '20784ff9'): 10, (794, '04b5d6f7'): 13,
            (825, '3b2bcb0c7'): 14, (840, '2bd227f81'): 15, (841, 'aae8e417c'): 15, (858, '3802597a1'): 16,
            (867, 'c98fd076e'): 16, (869, 'f63cbdbda'): 17,
        },
        '75-08384': {
            (4, 'ed2c999762'): 22, (5, '39e9c5ea1'): 17, (13, '334086185'): 18, (14, '963104440'): 19,
            (18, '5f6129030'): 20, (622, 'b534714ba'): 4, (674, '20784ff9'): 10, (825, '3b2bcb0c7'): 14,
            (840, '2bd227f81'): 15, (841, 'aae8e417c'): 15, (858, '3802597a1'): 16, (867, 'c98fd076e'): 16,
            (869, 'f63cbdbda'): 17,
        },
    }
    # The commit hash field of the FST/Gen3 BMS header: offset and size in the
    # un-escaped header entry, before the header's shift (fst_bms_header_shift)
    FST_BMS_COMMIT_FIELD = (0x6c, 16)

    @classmethod
    def fst_bms_commit(cls, raw):
        """The firmware package commit hash in an FST/Gen3 BMS file's header,
        or None when it is not readable (no header, no firmware part anchor,
        or not hex text ending in a NUL inside the field)."""
        try:
            header = cls.fst_header_entry(raw)
        except Exception:
            return None
        shift = cls.fst_bms_header_shift(header) if header else None
        if shift is None:
            return None
        offset, size = cls.FST_BMS_COMMIT_FIELD
        chunk = header[offset + shift:offset + shift + size]
        if len(chunk) < size or b'\x00' not in chunk:
            return None
        text = chunk.split(b'\x00')[0].decode('ascii', 'replace')
        return text if re.fullmatch(r'[0-9a-f]{7,15}', text) else None

    @classmethod
    def bms_map_revision(cls, raw, firmware_part, firmware_rev, firmware_build):
        """The BMS firmware revision for the maps that depend on it: the
        header's own, except that a revision of 0 is replaced by the one its
        firmware package (build number and commit hash) has in
        FST_BMS_PACKAGE_REVS, when both match an entry there."""
        if firmware_rev != 0 or not isinstance(firmware_build, int):
            return firmware_rev
        package = cls.FST_BMS_PACKAGE_REVS.get((firmware_part or '').strip())
        if not package:
            return firmware_rev
        return package.get((firmware_build, cls.fst_bms_commit(raw)), firmware_rev)
    PACK_IO_CONTROL_MY19_EARLY_BITS = 26

    @classmethod
    def pack_io_control_bit_names(cls, firmware_part, firmware_rev):
        """The datasheet's bit names for pack_io_control_flags under this BMS
        firmware (the log header's part and revision), or None when the
        datasheet does not map it."""
        part = (firmware_part or '').strip()
        if part in cls.PACK_IO_CONTROL_BMU_PARTS:
            return cls.PACK_IO_CONTROL_BITS_BMU
        if part != cls.PACK_IO_CONTROL_MY19_PART or not isinstance(firmware_rev, int):
            return None
        if firmware_rev in cls.PACK_IO_CONTROL_MY19_REVS:
            return cls.PACK_IO_CONTROL_BITS_MY19
        if firmware_rev in cls.PACK_IO_CONTROL_MY19_EARLY_REVS:
            return cls.PACK_IO_CONTROL_BITS_MY19[:cls.PACK_IO_CONTROL_MY19_EARLY_BITS]
        return None

    @classmethod
    def decode_pack_io_control_flags(cls, collected, firmware_part, firmware_rev):
        """After the walk, for every 0x4B/0x4C/0x4D record holding
        pack_io_control_flags: pack_io_control_flags_active, the names of its
        set bits (joined by ', ', or 'none'), by the map for the log header's
        firmware; None when the value is withheld or the firmware is not
        mapped. A set bit the map does not name shows as 'bit N'."""
        names = cls.pack_io_control_bit_names(firmware_part, firmware_rev)
        for _ts, payload, _num in collected:
            structured_data = payload.get('structured_data')
            if payload.get('message_type') not in ('0x4B', '0x4C', '0x4D') or not structured_data \
                    or 'pack_io_control_flags' not in structured_data:
                continue
            value = structured_data['pack_io_control_flags']
            if value is None or names is None:
                structured_data['pack_io_control_flags_active'] = None
                continue
            active = [names[bit] if bit < len(names) else 'bit %d' % bit for bit in range(32) if value >> bit & 1]
            structured_data['pack_io_control_flags_active'] = ', '.join(active) or 'none'

    @classmethod
    def bms_fault_names(cls, faults, bit_7_name='bit 7'):
        """bms_faults_active for a bms_faults byte: the names of its set bits
        joined by ', ', or 'none'."""
        return ', '.join(bit_7_name if bit == 0x80 else name
                         for bit, name in cls.BMS_FAULT_BITS if faults & bit) or 'none'

    @classmethod
    def name_bms_fault_bit_7(cls, collected, firmware_part):
        """After the walk: in each 0x4B/0x4C/0x4D record whose bms_faults has
        bit 7 set, name it as the datasheet does for the log header's BMS
        firmware: 'Temperature sensor alert' on the BMU (75-08274,
        75-08384), 'Power supply' on the MY19 BMS (75-08156). Other
        firmware keeps 'bit 7'."""
        part = (firmware_part or '').strip()
        name = cls.BMS_FAULT_BIT_7_BMU if part in cls.PACK_IO_CONTROL_BMU_PARTS else \
            cls.BMS_FAULT_BIT_7_MY19 if part == cls.PACK_IO_CONTROL_MY19_PART else None
        if name is None:
            return
        for _ts, payload, _num in collected:
            structured_data = payload.get('structured_data')
            if payload.get('message_type') not in ('0x4B', '0x4C', '0x4D') or not structured_data:
                continue
            faults = structured_data.get('bms_faults')
            if faults is None or structured_data.get('bms_faults_active') is None or not faults & 0x80:
                continue
            structured_data['bms_faults_active'] = cls.bms_fault_names(faults, name)

    @classmethod
    def bms_faults_unwritten(cls, message_type, raw):
        """True when bytes 1-7 of a 0x4B/0x4C/0x4D record's bms_faults field
        (payload 31-37 plus the tier shift) hold anything but zeros: the
        datasheet says they are never written, so the field then holds other
        bytes (stale text, or another record's bytes after a page break) and
        its byte 0 is not a fault reading. A page marker written over zero
        bytes there (its 0xf0 0xff, or part of them) does not count."""
        at = 31 + cls.BMS_CELL_TELEMETRY_TIERS[message_type][0]
        high = bytes(raw[at:at + 7])
        if len(high) < 7:
            return False
        run = high.strip(b'\x00')
        return bool(run) and run not in (b'\xf0', b'\xff', b'\xf0\xff')

    @classmethod
    def withhold_unwritten_faults(cls, collected):
        """For each decoded 0x4B/0x4C/0x4D entry in collected (the walk's
        (sort_timestamp, entry_payload, entry_num) list) that still shows
        bms_faults and whose bms_faults bytes 1-7 are not zero
        (bms_faults_unwritten): bms_faults and bms_faults_active are withheld
        (null, listed in corrupted_fields). Returns the number of entries
        changed."""
        changed = 0
        for _ts, payload, _num in collected:
            structured_data = payload.get('structured_data')
            if payload.get('message_type') not in ('0x4B', '0x4C', '0x4D') or not structured_data \
                    or structured_data.get('bms_faults') is None or not structured_data.get('raw_hex'):
                continue
            message_type = int(payload['message_type'], 16)
            if not cls.bms_faults_unwritten(message_type, bytes.fromhex(structured_data['raw_hex'])):
                continue
            names = {'bms_faults', 'bms_faults_active'} | set(structured_data.get('corrupted_fields') or ())
            cls._withhold_payload_fields(structured_data, names)
            changed += 1
        return changed

    @classmethod
    def bms_telemetry_status_fields(cls, message_type, x):
        """Status, temperature, capacity, limit and fault-flag fields shared by
        the BMS 0x4B/0x4C/0x4D shapes. Pure additions to bms_cell_telemetry's
        structured data; every value read from a payload byte that holds
        0xF0 or 0xFF is None. See analysis/bms_fields_and_text_events.md for
        the evidence. Returns (structured_data updates, conditions fragment)."""
        shift = cls.BMS_CELL_TELEMETRY_TIERS[message_type][0]
        key = (message_type, len(x))
        sentinels = cls.BMS_SENTINEL_BYTES

        def byte_at(offset, sentinels=sentinels):
            value = BinaryTools.unpack('uint8', x, offset)
            return None if value in sentinels else value

        def temperature_at(offset):
            # A signed byte (-2 C is 0xFE). 0xF0 / 0xFF stay None as before:
            # most are placeholders far from the readings around them, and
            # nothing in the record tells them from a real -16 / -1 C.
            value = byte_at(offset)
            return None if value is None else (value - 256 if value >= 0x80 else value)

        data = {}
        conditions = []

        # payload 10: the datasheet's sensor_read_failures (byte 0 of its
        # u32). Bit 5 (0x20) is the datasheet's "pack_current_ma unreadable":
        # pack_current_unreadable. On those records the current field holds
        # values far from any reading, with SOC 0.
        failures = byte_at(10 + shift)
        data['sensor_read_failures'] = failures
        data['pack_current_unreadable'] = None if failures is None else bool(failures & 0x20)

        # payload 38: the datasheet's bms_state, the BMS state machine's state
        # (0-9, the same values on the BMU and the MY19 BMS), with its name in
        # bms_state_label. A value above 9 is not a state (the datasheet:
        # download damage) and is withheld.
        state = byte_at(38 + shift)
        if state is not None and state >= len(cls.BMS_STATE_NAMES):
            state = None
        data['bms_state'] = state
        data['bms_state_label'] = None if state is None else cls.BMS_STATE_NAMES[state]

        # payload 25: the datasheet's temp_fuse_c, the fuse temperature (s8 C).
        data['temp_fuse_c'] = temperature_at(25 + shift)

        # payload 26-29: the datasheet's pack_io_control_flags, a four-byte
        # word, little endian, exposed raw.
        # Its bits are named after the walk, by the datasheet's map for the
        # header's BMS firmware (decode_pack_io_control_flags). All bytes
        # 0xF0/0xFF is a placeholder record: None.
        status_word_bytes = bytes(x[26 + shift:30 + shift])
        data['pack_io_control_flags'] = None if all(b in sentinels for b in status_word_bytes) else \
            BinaryTools.le_fit(x, 26 + shift, 4)

        # payload 30: the datasheet's bms_faults byte 0 (bms_faults is a u64
        # at payload 30; only bits 0-7 are written). Each set bit is an
        # active fault, named as the datasheet names it (bms_faults_active:
        # the names joined by ', ', or 'none'). Evidence: each bit
        # is set inside the window of its own fault's set and clear entries.
        # 0xF0 / 0xFF read as no data, as for the other bytes here. Withheld after the walk when bytes 1-7 hold anything
        # but zeros (withhold_unwritten_faults).
        faults = byte_at(30 + shift)
        data['bms_faults'] = faults
        data['bms_faults_active'] = None if faults is None else cls.bms_fault_names(faults)

        if message_type == 0x4b:
            data['pack_voltage_unreadable'] = cls._pack_voltage_unreadable(byte_at(11))
            if key == (0x4b, 39):
                # The datasheet's entry_error_flags byte 0, which the 2019-20
                # SR/F firmware (MY19 BMS 8, 9, 11) sets to 1 in a reduced-
                # reporting state, with sensor_read_failures (our payload 10)
                # 0x10 and SOC and current 0. Evidence
                # (analysis/gen3_bms_d4.md section 5.6): 1 exactly when payload
                # 10 is 0x10 in 981 of 981 records, SOC and current 0 in 296 of
                # the 303 with 1. Kept as read.
                data['entry_error_flags'] = byte_at(6)
        elif key in ((0x4d, 69), (0x4d, 71)):
            data['pack_voltage_unreadable'] = cls._pack_voltage_unreadable(byte_at(19))

        if key in cls.BMS_CELL_INDEX_OFFSETS:
            at = cls.BMS_CELL_INDEX_OFFSETS[key]
            data['lowest_cell_index'] = byte_at(at)
            data['highest_cell_index'] = byte_at(at + 1)

        if key in cls.BMS_CELL_TEMPERATURE_OFFSETS:
            coldest_at, hottest_at = cls.BMS_CELL_TEMPERATURE_OFFSETS[key]
            data['min_cell_temp_c'] = temperature_at(coldest_at)
            data['max_cell_temp_c'] = temperature_at(hottest_at)

        if key in cls.BMS_CAPACITY_OFFSETS:
            for name, at in zip(('adj_pack_cap_mah', 'est_pack_cap_mah'), cls.BMS_CAPACITY_OFFSETS[key]):
                value = BinaryTools.unpack('uint32', x, at) if len(x) >= at + 4 else None
                data[name] = None if value is None or value > cls.BMS_CAPACITY_MAX_MAH else value

        if key in cls.BMS_CHARGE_LIMIT_OFFSETS:
            limit = BinaryTools.unpack('uint16', x, cls.BMS_CHARGE_LIMIT_OFFSETS[key])
            data['max_chg_amps'] = None if limit in cls.BMS_U16_SENTINELS else limit

        if key in cls.BMS_DISCHARGE_LIMIT_OFFSETS:
            limit = BinaryTools.unpack('uint16', x, cls.BMS_DISCHARGE_LIMIT_OFFSETS[key])
            data['max_disch_amps'] = None if limit in cls.BMS_U16_SENTINELS else limit

        if key in cls.BMS_SOC_MEAS_DISCH_OFFSETS:
            value = byte_at(cls.BMS_SOC_MEAS_DISCH_OFFSETS[key])
            data['soc_meas_disch_pct'] = None if value is None or value > 100 else value

        if key in cls.BMS_IMBALANCE_OFFSETS:
            at = cls.BMS_IMBALANCE_OFFSETS[key]
            data['cell_imbalance_mv'] = None if BinaryTools.unpack('uint16', x, at) in cls.BMS_U16_SENTINELS \
                else BinaryTools.unpack('int16', x, at)

        for name, text in (('temp_fuse_c', 'Tfuse'), ('max_cell_temp_c', 'Tcellmax'),
                           ('min_cell_temp_c', 'Tcellmin')):
            if name in data:
                conditions.append(f"{text}:{'n/a' if data[name] is None else data[name]}C")
        if 'lowest_cell_index' in data:
            conditions.append('Cells:low#{} high#{}'.format(
                *('n/a' if data[k] is None else data[k] for k in ('lowest_cell_index', 'highest_cell_index'))))
        if 'adj_pack_cap_mah' in data:
            v = data['adj_pack_cap_mah']
            conditions.append(f"Cap:{'n/a' if v is None else format(v / 1000.0, '.3f')}Ah")
        if 'max_chg_amps' in data:
            v = data['max_chg_amps']
            conditions.append(f"ChgLim:{'n/a' if v is None else v}A")
        if 'max_disch_amps' in data:
            v = data['max_disch_amps']
            conditions.append(f"DisLim:{'n/a' if v is None else v}A")
        if 'cell_imbalance_mv' in data:
            v = data['cell_imbalance_mv']
            conditions.append(f"Imb:{'n/a' if v is None else v}mV")
        if data.get('bms_state_label') is not None:
            conditions.append(f"State:{data['bms_state_label']}")
        return data, ', '.join(conditions)

    @classmethod
    def bms_cell_telemetry(cls, message_type, x):
        """Types 0x4B/0x4C/0x4D, BMS side - cell telemetry snapshot.

        Decodes low/unloaded-low/high cell voltage, state of charge,
        battery current and pack voltage, plus the shared 6-byte prefix.
        Every other byte, including the one previously read as a BMS
        temperature (see analysis/bms_fst_offset_shift_test.md's
        2026-09-24 correction), is unidentified and is kept as-is in
        raw_hex rather than guessed at. A payload whose length is not one
        of the two confirmed lengths for its tier, or whose sub-second
        prefix value is out of range, falls back to the raw-hex report
        unhandled_entry_format() already gives these types.
        """
        shift, valid_lengths = cls.BMS_CELL_TELEMETRY_TIERS[message_type]
        short = (message_type, len(x)) in cls.BMS_CELL_TELEMETRY_SHORT
        if len(x) not in valid_lengths and not short:
            return cls.unhandled_entry_format(message_type, x)

        prefix = cls.fst_entry_prefix(x)
        if prefix['subsecond_us'] > cls.FST_SUBSECOND_MAX_US:
            return cls.unhandled_entry_format(message_type, x)

        base = cls.BMS_CELL_TELEMETRY_FIELD_BASE + shift
        if short and not cls._short_cell_record_shape(x, base):
            return cls.unhandled_entry_format(message_type, x)
        voltage_low = BinaryTools.unpack('uint16', x, base + 0)
        voltage_unloaded = BinaryTools.unpack('uint16', x, base + 2)
        voltage_high = BinaryTools.unpack('uint16', x, base + 4)
        soc = BinaryTools.unpack('uint8', x, base + 6)
        current_ma = BinaryTools.unpack('int32', x, base + 7)

        structured_data = dict(prefix)
        structured_data.update({
            'voltage_low_cell_volts': voltage_low / 1000.0,
            'voltage_unloaded_cell_volts': voltage_unloaded / 1000.0,
            'voltage_high_cell_volts': voltage_high / 1000.0,
            'state_of_charge_percent': soc,
            'battery_current_amps': current_ma / 1000.0,
        })
        if not short:
            # 0xFFFFFF (16777.215 V) is unwritten fill, not a voltage.
            structured_data['pack_voltage_volts'] = none_if_any_none(
                lambda v: v / 1000.0, BinaryTools.not_fill(BinaryTools.le_fit(x, base + 25, 3), 0xffffff))

        status, status_conditions = cls.bms_telemetry_status_fields(message_type, x)
        structured_data.update(status)
        # sensor_read_failures exactly 0x20 (the pack current unreadable and
        # no other failure) and no unloaded-cell reading: the record says
        # its unloaded cell, SOC and current are not readings. The pack and
        # cell voltages are real and stay.
        if voltage_unloaded == 0 and status.get('sensor_read_failures') == cls.BMS_CURRENT_UNREADABLE_ONLY:
            structured_data['voltage_unloaded_cell_volts'] = None
            structured_data['state_of_charge_percent'] = None
            structured_data['battery_current_amps'] = None
        # A record with no unloaded-cell reading and SOC 0 while the pack is
        # at 100 V or more and both cells read 2.5-4.3 V: a pack that full is
        # not at 0%, so the SOC was not reported, and neither was the unloaded
        # cell. A current of 0 there is not a reading either; any other
        # current is kept. The pack and cell voltages stay.
        elif cls._cell_reading_not_reported(voltage_low, voltage_unloaded, voltage_high, soc,
                                            structured_data.get('pack_voltage_volts')):
            structured_data['voltage_unloaded_cell_volts'] = None
            structured_data['state_of_charge_percent'] = None
            if current_ma == 0:
                structured_data['battery_current_amps'] = None
        # SOC 0 on a pack of 100 V or more, whatever the unloaded cell reads:
        # a genuine 0% reads 84-88 V and 1-3% 90-100 V, so a pack that full
        # is not at 0%. The SOC was not reported, and a current of 0 is no
        # reading either; any other current, and the cells, stay. (The rule
        # reads the same fields as the one above, so the damaged-input
        # handling of _restore_cell_rule_readings covers it.)
        elif soc == 0 and (structured_data.get('pack_voltage_volts') or 0) >= cls.CELL_SOC_ZERO_FULL_PACK_VOLTS:
            structured_data['state_of_charge_percent'] = None
            if current_ma == 0:
                structured_data['battery_current_amps'] = None
        structured_data['raw_hex'] = bytes(x).hex()

        conditions = (
            f"SOC:{text_or_na(structured_data['state_of_charge_percent'])}%, Vlow:{voltage_low}mV, Vhigh:{voltage_high}mV, "
            + (f"Vpack:{text_or_na(structured_data['pack_voltage_volts'], '.3f')}V, " if not short else '')
            + f"I:{text_or_na(structured_data['battery_current_amps'], '.3f')}A"
        )
        if status_conditions:
            conditions += ', ' + status_conditions

        return {
            'event': 'BMS Cell Telemetry',
            'conditions': conditions,
            'structured_data': structured_data
        }

    CELL_SOC_ZERO_FULL_PACK_VOLTS = 100
    # sensor_read_failures byte 0 with only bit 5 (pack current unreadable) set
    BMS_CURRENT_UNREADABLE_ONLY = 0x20

    @staticmethod
    def _cell_reading_not_reported(voltage_low, voltage_unloaded, voltage_high, soc, pack_volts):
        """The rule above: no unloaded-cell reading, SOC 0, the pack at 100 V
        or more and both cells 2.5-4.3 V."""
        return (voltage_unloaded == 0 and soc == 0 and (pack_volts or 0) >= 100
                and 2500 <= voltage_low <= 4300 and 2500 <= voltage_high <= 4300)

    # The fields that rule reads, as (offset from the block base, length).
    CELL_RULE_FIELD_BYTES = {
        'voltage_low_cell_volts': (0, 2),
        'voltage_unloaded_cell_volts': (2, 2),
        'voltage_high_cell_volts': (4, 2),
        'state_of_charge_percent': (6, 1),
        'battery_current_amps': (7, 4),
        'pack_voltage_volts': (25, 3),
    }

    @classmethod
    def _cell_rule_fields_in(cls, message_type, lo, hi):
        """Of the fields the not-reported rule reads, those with a byte in
        payload[lo:hi]."""
        base = cls.BMS_CELL_TELEMETRY_FIELD_BASE + cls.BMS_CELL_TELEMETRY_TIERS[message_type][0]
        return {name for name, (a, n) in cls.CELL_RULE_FIELD_BYTES.items() if base + a < hi and lo < base + a + n}

    @classmethod
    def _cell_rule_fields_changed(cls, message_type, message, modified):
        """Of the fields the not-reported rule reads, those whose own bytes
        differ between message and modified (every one when the lengths
        differ)."""
        if len(message) != len(modified):
            return set(cls.CELL_RULE_FIELD_BYTES)
        base = cls.BMS_CELL_TELEMETRY_FIELD_BASE + cls.BMS_CELL_TELEMETRY_TIERS[message_type][0]
        return {name for name, (a, n) in cls.CELL_RULE_FIELD_BYTES.items()
                if bytes(message[base + a:base + a + n]) != bytes(modified[base + a:base + a + n])}

    @classmethod
    def _capacity_bytes_changed(cls, found, message_type, message, modified):
        """Into found ({capacity key: set of damaged byte positions 0-3}):
        the bytes of each pack capacity that differ between message and
        modified (all four when the lengths differ)."""
        offsets = cls.BMS_CAPACITY_OFFSETS.get((message_type, len(message)))
        if not offsets:
            return
        for name, at in zip(('adj_pack_cap_mah', 'est_pack_cap_mah'), offsets):
            if len(message) != len(modified):
                found.setdefault(name, set()).update(range(4))
                continue
            changed = {i for i in range(4) if message[at + i] != modified[at + i]}
            if changed:
                found.setdefault(name, set()).update(changed)

    @classmethod
    def _restore_capacity_readings(cls, structured_data, message_type, message, damaged, withheld):
        """A pack capacity whose page-marker damage is its fourth byte only
        (damaged: from _capacity_bytes_changed) is shown from its three
        intact bytes: a capacity a pack can have (BMS_CAPACITY_MAX_MAH, below
        2**24) has a fourth byte of 0, so the lost byte holds nothing a
        reading needs. It is taken out of withheld (the set of field names
        about to be withheld); a value over the bound stays withheld.
        Mutates both."""
        offsets = cls.BMS_CAPACITY_OFFSETS.get((message_type, len(message)))
        if not offsets:
            return
        already = set(structured_data.get('corrupted_fields') or ())
        for name, at in zip(('adj_pack_cap_mah', 'est_pack_cap_mah'), offsets):
            if damaged.get(name) != {3} or name not in structured_data or name in already:
                continue
            value = BinaryTools.le_fit(message, at, 3)
            if value is not None and value <= cls.BMS_CAPACITY_MAX_MAH:
                structured_data[name] = value
                withheld.discard(name)

    CELL_RULE_INPUTS = frozenset(['voltage_low_cell_volts', 'voltage_unloaded_cell_volts', 'voltage_high_cell_volts',
                                  'state_of_charge_percent', 'pack_voltage_volts'])

    @classmethod
    def _restore_cell_rule_readings(cls, structured_data, message_type, message, damaged, withheld):
        """For a 0x4B/0x4C/0x4D record where bytes of a field the
        not-reported rule decides on are damaged (damaged: the damaged field
        names, from _cell_rule_fields_changed): whether the rule applies then
        rests on bytes that are not the record's, in the record's own decode
        or in the filled decodes that find the damaged fields. So the unloaded
        cell, SOC and current whose own bytes are intact are shown at the
        record's own values and taken out of withheld (the set of field names
        about to be withheld); those whose own bytes are damaged are added to
        it. Mutates both. When the failure flags are withheld as well, the
        three are withheld. Records where no input of the rule is damaged,
        and records whose failure byte is exactly 0x20, are left alone."""
        if message_type not in cls.BMS_CELL_TELEMETRY_TIERS:
            return
        outputs = ('voltage_unloaded_cell_volts', 'state_of_charge_percent', 'battery_current_amps')
        if withheld & {'pack_current_unreadable', 'sensor_read_failures'}:
            # The failure flags are damaged too, so whether these were taken
            # at all is not known: they are withheld.
            if structured_data.get('voltage_unloaded_cell_volts') is None:
                withheld.update(outputs)
            return
        if not damaged & cls.CELL_RULE_INPUTS \
                or structured_data.get('sensor_read_failures') == cls.BMS_CURRENT_UNREADABLE_ONLY:
            return
        base = cls.BMS_CELL_TELEMETRY_FIELD_BASE + cls.BMS_CELL_TELEMETRY_TIERS[message_type][0]
        if len(message) < base + 11:
            return
        raw = {
            'voltage_unloaded_cell_volts': BinaryTools.unpack('uint16', message, base + 2) / 1000.0,
            'state_of_charge_percent': BinaryTools.unpack('uint8', message, base + 6),
            'battery_current_amps': BinaryTools.unpack('int32', message, base + 7) / 1000.0,
        }
        already = set(structured_data.get('corrupted_fields') or ())
        for name, value in raw.items():
            if name in damaged:
                withheld.add(name)
            elif name not in already:
                structured_data[name] = value
                withheld.discard(name)

    @classmethod
    def _short_cell_record_shape(cls, x, base):
        """A short-variant record is taken only when its cell block reads as
        one: low and high cell 2.5-4.3 V with high >= low, the unloaded cell 0
        or in that range, and a state of charge up to 100%. Records at these
        lengths that fail this, or that hold another entry's 0xb2 header
        together with a run of text, are misframed and stay undecoded."""
        low, unloaded, high = (BinaryTools.unpack('uint16', x, base + i) for i in (0, 2, 4))
        cells = (2500 <= low <= 4300 and 2500 <= high <= 4300 and high >= low
                 and (unloaded == 0 or 2500 <= unloaded <= 4300))
        if not cells or x[base + 6] > 100:
            return False
        return not (0xb2 in x[6:] and re.search(rb'[A-Za-z]{5}', bytes(x)))

    @classmethod
    def state_snapshot_dispatch(cls, message_type, x):
        """Types 0x4B/0x4C/0x4D dispatch: try the MBB-side State Snapshot
        shape first (state_snapshot), then the BMS-side cell telemetry
        shape (bms_cell_telemetry). The two never overlap (state_snapshot's
        lengths are 46/77/89, bms_cell_telemetry's are 43/45, 61/63, 69/71 -
        confirmed disjoint in analysis/bms_fst_type_family_recheck.md), so
        this changes nothing for any entry that already decoded as a State
        Snapshot; it only adds a second real decode for the shapes that
        previously fell through both checks to the raw-hex fallback.
        """
        result = cls.state_snapshot(message_type, x)
        if result.get('event') == 'State Snapshot':
            return result
        return cls.bms_cell_telemetry(message_type, x)

    # Fields shared by the state-tagged telemetry family 0x51 / 0x52 / 0x53,
    # all addressed relative to the start of the 4-byte state tag (analysis/
    # gen3_page_claims.md, Phase 2 and the follow-up sections). The block in
    # front of the tag is aligned from the tag, so it is at the same
    # tag-relative offsets in every length variant:
    #   tag-25  validity flag byte (see TELEMETRY_*_FLAG_MASK)
    #   tag-21  u24 LE, mV, 0.1 V steps - DC bus voltage
    #   tag-17  i32 LE, mA, 0.1 A steps - DC bus current
    #   tag-13  u16 LE - motor RPM
    #   tag+5   u8 - temp_flags, one "read failed" bit per temperature (see
    #       TELEMETRY_TEMP_FLAG_BITS); a temperature whose bit is set is None
    #   tag+9   i32 LE - ambient temperature. The unit depends on the MBB
    #       firmware that wrote the entry: C x 100 on rev 13-17 and 20+,
    #       plain C on rev 18-19 (see telemetry_ambient)
    #   tag+13/17/21/25  i32 LE (range of an i8), C - motor temperature,
    #       inverter temperature, pack warmest, pack coldest (signed 32-bit
    #       words, see telemetry_extended_fields; until 2026-10-01 these
    #       were read as unsigned bytes, so a negative temperature showed
    #       as 256 minus its magnitude). The motor and inverter names are
    #       the firmware's own (Motor_Temp, Inverter_Temp), from John
    #       Myers' (atomicdog) Gen3 log format datasheet. Both belong to
    #       the controller validity group (zero exactly when that flag is
    #       set).
    # The tail after the temperatures is present only in some variants; the
    # offsets below are tag-relative and the four bytes of the tail that the
    # short variants lack are the 12 V battery voltage and its pad, so every later
    # field sits 4 bytes earlier in them:
    #   +29 u24 LE, uV - battery_12v_volts, long variants only. The
    #       battery-side sense point of the Gen3 12 V system: with the DC-DC
    #       converter running it is the same node as the converter output,
    #       but it stays meaningful when the converter is off. It does not
    #       exist on legacy bikes or on the Gen3 short variants (firmware
    #       13-30). Evidence (analysis/bms_fields_and_text_events.md, Items 5
    #       and 7): it equals the "Battery" value in the MBB's
    #       "Requesting/Stopping 12v charge" text (median difference 0, within
    #       50 mV in 98.3% of 21,643 joined entries, correlation 0.994), not
    #       that text's "DC-DC" value (about 0.29 V) or its "Combined" value
    #       (0.73 V lower); and it sits on the ADC lattice
    #       v = 5128 x k + 4864 uV (5.128 mV LSB, about 21 V full scale) in
    #       46,966 of 46,967 entries. Formerly keyed dc_dc_bus_voltage_volts.
    #   +35/+31 u24 LE - cumulative distance counter, never decreases,
    #       advances only while RUN; distance_km = counter x 0.1 km (the unit
    #       is a decision, see TELEMETRY_DISTANCE_KM_PER_UNIT).
    #   +39/+35 s32 LE - speed in mm/h (the datasheet's speed_mm_hr);
    #       speed_kmh = value / 1e6. Every non-negative value is an exact
    #       multiple of 18,750 (0.01875 km/h). A negative value is not a
    #       speed and gives None.
    #   +43/+39 u16 LE - estimated range in km x 100; range_km = value /
    #       100, None when the value is 0xFFFF.
    # message_type, payload length -> {field: tag-relative offset}
    TELEMETRY_TAIL_FIELDS = {
        (0x51, 68): {'aux': 29},
        (0x52, 81): {'modules': 29, 'contactors': 30, 'counter': 31, 'speed': 35, 'range': 39},
        (0x52, 85): {'aux': 29, 'modules': 33, 'contactors': 34, 'counter': 35, 'speed': 39, 'range': 43},
        # 93 bytes (MBB firmware rev 13-15): the 95-byte layout without its
        # last two bytes (the datasheet's bms_avg_dis_allow and
        # bms_avg_chg_allow), every other field at the same offset
        (0x53, 93): {'modules': 29, 'contactors': 30, 'counter': 31, 'speed': 35, 'range': 39, 'fault': 42},
        (0x53, 95): {'modules': 29, 'contactors': 30, 'counter': 31, 'speed': 35, 'range': 39, 'fault': 42},
        (0x53, 99): {'aux': 29, 'modules': 33, 'contactors': 34, 'counter': 35, 'speed': 39, 'range': 43,
                     'fault': 46},
    }
    # 0x52 / 0x53 only (decoded in vehicle_state_telemetry_tier; names from
    # John Myers' (atomicdog) Gen3 datasheet, periodic_medium2/large2;
    # evidence in analysis/gen3_mbb_partials.md section 5):
    #   tag-29  u8 - freeze_med2_flags, the datasheet's freeze flags byte, kept
    #       as the value read. Bit 0x20 is set only outside RUN and always
    #       with speed 0 (the datasheet: speed not valid); bit 0x80 exactly
    #       when no contactor is closed; bit 0x40 is not identified.
    #   tag-33  u8, 0x53 at 95 bytes only - freeze_med2_err, the
    #       datasheet's freeze error byte: 0xc0 exactly when no BMS module is
    #       on CAN, else 0 (at 99 bytes the same byte is constant 0).
    #   modules / contactors  u8 - BMS modules on CAN (1 or 2, fixed per
    #       bike) and contactors closed (never more than the modules; both 0
    #       only in HIB, STOP and PWSU).
    #   fault  u8 - controller_fault_code: its nonzero values (101, 200, 50,
    #       21) are the codes of the MBB's "controller warning N" text. No
    #       code table is known.
    TELEMETRY_TIER_FLAG_FIELDS = {
        (0x52, 81): {-29: 'freeze_med2_flags'},
        (0x52, 85): {-29: 'freeze_med2_flags'},
        (0x53, 93): {-29: 'freeze_med2_flags', -33: 'freeze_med2_err'},
        (0x53, 95): {-29: 'freeze_med2_flags', -33: 'freeze_med2_err'},
        (0x53, 99): {-29: 'freeze_med2_flags'},
    }
    # 0x52 at 81 bytes, tag+41 (payload 80), the datasheet's
    # bms_lowest_dis_allow position: on MBB firmware rev 15 and earlier it
    # repeats the coldest pack temperature (s8 C; equal to
    # pack_temperature_coldest_c in 40 of 40 entries, 5 files, rev 13-15);
    # from rev 16 it is 0 in every entry (3,280; 5 more are 0xff erase fill),
    # so it is None there and without a revision (analysis/gen3_mbb_d3c.md).
    TELEMETRY_COLDEST_REPEAT = {(0x52, 81): 41}
    TELEMETRY_COLDEST_REPEAT_MAX_REV = 15
    # Validity flag byte: two bit groups, set when the group's fields read as
    # zero because the source is not reporting. Confirmed on all 82,840
    # entries of the FST file set: the controller group (mask 0x1E) is set
    # exactly when the DC bus voltage is zero (and then DC bus current, RPM,
    # speed and the motor/controller temperatures are all zero too); the BMS
    # group (mask 0xE0) is set only when the pack voltage and current are
    # zero. A held, non-zero DC bus voltage while charging is NOT flagged.
    TELEMETRY_CONTROLLER_FLAG_MASK = 0x1E
    TELEMETRY_BMS_FLAG_MASK = 0xE0
    # The status flag byte (tag-25) and temp_flags (tag+5) use one bit map on
    # MBB firmware rev 18 and later and the same map shifted up one bit on rev
    # 13-17. In the status byte, bits 1, 3 and 5 (0x2A) occur only in the rev
    # 18+ map and bits 2, 4 and 7 (0x94) only in the shifted one, so an entry
    # with a set status bit names its own map; checked on 96,610 entries
    # against the firmware revision of the file and of 0x4E updates, 7
    # exceptions, all shifted entries in rev 20-21 files.
    TELEMETRY_STATUS_REV18_ONLY_BITS = 0x2A
    TELEMETRY_STATUS_REV13_17_ONLY_BITS = 0x94
    # temp_flags, rev 18+ map: bit -> temperature whose read failed. On rev
    # 13-17 each bit sits one higher.
    TELEMETRY_TEMP_FLAG_BITS = (
        (1, 'ambient_temperature_c'),
        (2, 'motor_temp_c'),
        (3, 'inverter_temp_c'),
        (4, 'pack_temperature_warmest_c'),
        (5, 'pack_temperature_coldest_c'),
    )
    # Ambient: a raw value inside this range reads as a plausible temperature
    # both as plain C and as C x 100 (-0.4 to 0.6 C), so only the firmware
    # revision can settle it; a raw value outside it is C x 100 on every
    # firmware, since it is no plausible plain C reading.
    TELEMETRY_AMBIENT_PLAIN_RANGE = (-40, 60)
    TELEMETRY_AMBIENT_PLAIN_REVS = (18, 19)
    # A scaled ambient outside this range is withheld as implausible.
    TELEMETRY_AMBIENT_PLAUSIBLE_C = (-40.0, 80.0)
    TELEMETRY_RANGE_NOT_AVAILABLE = 0xFFFF
    # Speed is logged in mm/h in steps of 18,750 (0.01875 km/h).
    TELEMETRY_SPEED_STEP = 18750
    TELEMETRY_SPEED_MM_PER_KM = 1e6
    # Distance counter unit: 0.1 km. Chosen by the project owner; the data are
    # consistent with it but do not pin it down independently (fitted 0.096 km
    # per unit from 0.0599 mi, within the +-4% per-model spread; see analysis/
    # gen3_page_claims.md, Phase 3 Part 1 and Phase 4 Item 3).
    TELEMETRY_DISTANCE_KM_PER_UNIT = 0.1

    # --- Declared payload layouts (analysis/coverage_rebaseline_layouts.md) ---
    # What every payload byte of a decoder that keeps raw_hex is. The coverage
    # classifier (tools/coverage_audit.py) reads this instead of treating the
    # mere presence of raw_hex as "partially decoded". Each offset is exactly
    # one of:
    #   field     consumed into a named structured value
    #   reserved  provably not information: exactly constant in every
    #             corpus entry of that type and length whose page-marker-free
    #             bytes were measured (the entry is excluded from the test
    #             only if the 00 f0 ff 00 marker overwrote some of its
    #             bytes), a byte proven to duplicate another decoded byte,
    #             or a structural byte with a documented role
    #   unknown   not understood yet. A byte that is near-constant but varies
    #             even rarely is unknown, not reserved: several real fields
    #             (the BMS fault-flag bytes) are near-constant with rare
    #             meaningful exceptions.
    # payload_layout() returns the segments of one (type, length) as
    # (start, stop, kind, label) with stop exclusive, covering the payload
    # exactly; label is the field name, the reserved evidence, or a note for
    # unknown bytes. It returns None for a type and length no raw_hex
    # decoder accepts. Nothing here is added to structured_data.
    LAYOUT_FIELD = 'field'
    LAYOUT_RESERVED = 'reserved'
    LAYOUT_UNKNOWN = 'unknown'

    # Tag-relative layout shared by 0x51 / 0x52 / 0x53 (rel = payload offset
    # minus the start of the 4-byte state tag): (rel_start, width, name).
    # Resolved per length by payload_layout(); the bytes the tiers insert
    # between the prefix and this block, and any bytes between fields, are
    # reserved or unknown according to TELEMETRY_RESERVED_BYTES.
    TELEMETRY_LAYOUT_PREFIX = (
        (0, 4, 'subsecond_us'), (4, 1, 'sequence'), (5, 1, 'marker'),
    )
    TELEMETRY_LAYOUT_REL = (
        (-25, 1, 'motor_controller_data_valid/bms_data_valid'),
        (-21, 3, 'dc_bus_voltage_volts'),
        (-17, 4, 'dc_bus_current_amps'),
        (-13, 2, 'motor_rpm'),
        (-9, 1, 'state_of_charge_percent'),
        (-8, 4, 'pack_voltage_volts'),
        (-4, 4, 'battery_current_amps'),
        (0, 4, 'state'),
        (5, 1, 'temp_flags'),
        (9, 4, 'ambient_temperature_c'),
        (13, 4, 'motor_temp_c'),
        (17, 4, 'inverter_temp_c'),
        (21, 4, 'pack_temperature_warmest_c'),
        (25, 4, 'pack_temperature_coldest_c'),
    )
    TELEMETRY_TAIL_WIDTHS = {'aux': (3, 'battery_12v_volts'), 'counter': (3, 'distance_km'),
                             'speed': (4, 'speed_kmh'), 'range': (2, 'range_km'),
                             'modules': (1, 'num_can_modules'), 'contactors': (1, 'num_contactors_closed'),
                             'fault': (1, 'controller_fault_code')}
    VEHICLE_STATE_TELEMETRY_LENGTHS = (64, 68)
    BMS_STORAGE_STATS_LENGTH = 10
    HIGH_MOTOR_CONTROLLER_TEMP_LENGTH = 6
    GEN3_FIRMWARE_BUILD_INFO_LENGTHS = (58, 60)
    # (message_type, length) -> {offset: evidence} for bytes that are not
    # fields but are provably not information (see above).
    TELEMETRY_RESERVED_BYTES = {
        (0x51, 64): {41: "zero in all but 2 of 32395 0x51/64 entries; those 2 (files 20250930_15.48_538ZFEZ79PCL23966_6, 20260801_16.09_538ZFCZ74NCP20356_6) have the entry tail erased to 0xff from this byte on, so the value is erase fill, not data", 42: "zero in all but 2 of 32395 0x51/64 entries; those 2 (files 20250930_15.48_538ZFEZ79PCL23966_6, 20260801_16.09_538ZFCZ74NCP20356_6) have the entry tail erased to 0xff from this byte on, so the value is erase fill, not data", 43: "zero in all but 2 of 32395 0x51/64 entries; those 2 (files 20250930_15.48_538ZFEZ79PCL23966_6, 20260801_16.09_538ZFCZ74NCP20356_6) have the entry tail erased to 0xff from this byte on, so the value is erase fill, not data", 6: "constant 0x00 in all 32395 marker-free accepted entries", 7: "constant 0x00 in all 32395 marker-free accepted entries", 8: "constant 0x00 in all 32395 marker-free accepted entries", 9: "constant 0x00 in all 32395 marker-free accepted entries", 11: "constant 0x00 in all 32395 marker-free accepted entries", 12: "constant 0x00 in all 32395 marker-free accepted entries", 13: "constant 0x00 in all 32395 marker-free accepted entries", 17: "constant 0x00 in all 32395 marker-free accepted entries", 24: "constant 0x00 in all 32395 marker-free accepted entries", 25: "constant 0x00 in all 32395 marker-free accepted entries", 39: "constant 0x00 in all 32395 marker-free accepted entries"},
        (0x51, 68): {39: "zero in all but 1 of 42630 0x51/68 entries; that one (file 20250810_22.49_538ZFDZ76PCK25410_6, entry 682) has its tail overwritten by the ASCII text 'hanged. Old: 0x0000 New: 0x00', so the value is text, not data", 41: "zero in all but 1 of 42630 0x51/68 entries; that one (file 20250810_22.49_538ZFDZ76PCK25410_6, entry 682) has its tail overwritten by the ASCII text 'hanged. Old: 0x0000 New: 0x00', so the value is text, not data", 42: "zero in all but 1 of 42630 0x51/68 entries; that one (file 20250810_22.49_538ZFDZ76PCK25410_6, entry 682) has its tail overwritten by the ASCII text 'hanged. Old: 0x0000 New: 0x00', so the value is text, not data", 43: "zero in all but 1 of 42630 0x51/68 entries; that one (file 20250810_22.49_538ZFDZ76PCK25410_6, entry 682) has its tail overwritten by the ASCII text 'hanged. Old: 0x0000 New: 0x00', so the value is text, not data", 67: "zero in all but 1 of 42630 0x51/68 entries; that one (file 20250810_22.49_538ZFDZ76PCK25410_6, entry 682) has its tail overwritten by the ASCII text 'hanged. Old: 0x0000 New: 0x00', so the value is text, not data", 6: "constant 0x00 in all 42630 marker-free accepted entries", 7: "constant 0x00 in all 42630 marker-free accepted entries", 8: "constant 0x00 in all 42630 marker-free accepted entries", 9: "constant 0x00 in all 42630 marker-free accepted entries", 11: "constant 0x00 in all 42630 marker-free accepted entries", 12: "constant 0x00 in all 42630 marker-free accepted entries", 13: "constant 0x00 in all 42630 marker-free accepted entries", 17: "constant 0x00 in all 42630 marker-free accepted entries", 24: "constant 0x00 in all 42630 marker-free accepted entries", 25: "constant 0x00 in all 42630 marker-free accepted entries"},
        (0x52, 81): {73: "zero in all but 1 of 3325 0x52/81 entries; that one has the entry tail erased to 0xff from this byte on, so the value is erase fill, not data", 6: "constant 0x00 in all 3468 marker-free accepted entries", 7: "constant 0x00 in all 3468 marker-free accepted entries", 8: "constant 0x00 in all 3468 marker-free accepted entries", 9: "constant 0x00 in all 3468 marker-free accepted entries", 11: "constant 0x00 in all 3468 marker-free accepted entries", 12: "constant 0x00 in all 3468 marker-free accepted entries", 13: "constant 0x00 in all 3468 marker-free accepted entries", 15: "constant 0x00 in all 3468 marker-free accepted entries", 16: "constant 0x00 in all 3468 marker-free accepted entries", 17: "constant 0x00 in all 3468 marker-free accepted entries", 21: "constant 0x00 in all 3468 marker-free accepted entries", 28: "constant 0x00 in all 3468 marker-free accepted entries", 29: "constant 0x00 in all 3468 marker-free accepted entries", 43: "constant 0x00 in all 3468 marker-free accepted entries", 45: "constant 0x00 in all 3468 marker-free accepted entries", 46: "constant 0x00 in all 3468 marker-free accepted entries", 47: "constant 0x00 in all 3468 marker-free accepted entries", 53: "constant 0x00 in all 3468 marker-free accepted entries", 54: "constant 0x00 in all 3468 marker-free accepted entries", 55: "constant 0x00 in all 3468 marker-free accepted entries"},
        (0x52, 85): {6: "constant 0x00 in all 5561 marker-free accepted entries", 7: "constant 0x00 in all 5561 marker-free accepted entries", 8: "constant 0x00 in all 5561 marker-free accepted entries", 9: "constant 0x00 in all 5561 marker-free accepted entries", 11: "constant 0x00 in all 5561 marker-free accepted entries", 12: "constant 0x00 in all 5561 marker-free accepted entries", 13: "constant 0x00 in all 5561 marker-free accepted entries", 15: "constant 0x00 in all 5561 marker-free accepted entries", 16: "constant 0x00 in all 5561 marker-free accepted entries", 17: "constant 0x00 in all 5561 marker-free accepted entries", 21: "constant 0x00 in all 5561 marker-free accepted entries", 28: "constant 0x00 in all 5561 marker-free accepted entries", 29: "constant 0x00 in all 5561 marker-free accepted entries", 43: "constant 0x00 in all 5561 marker-free accepted entries", 45: "constant 0x00 in all 5561 marker-free accepted entries", 46: "constant 0x00 in all 5561 marker-free accepted entries", 47: "constant 0x00 in all 5561 marker-free accepted entries", 53: "constant 0x00 in all 5561 marker-free accepted entries", 54: "constant 0x00 in all 5561 marker-free accepted entries", 55: "constant 0x00 in all 5561 marker-free accepted entries", 57: "constant 0x00 in all 5561 marker-free accepted entries", 58: "constant 0x00 in all 5561 marker-free accepted entries", 59: "constant 0x00 in all 5561 marker-free accepted entries", 61: "constant 0x00 in all 5561 marker-free accepted entries", 62: "constant 0x00 in all 5561 marker-free accepted entries", 63: "constant 0x00 in all 5561 marker-free accepted entries", 65: "constant 0x00 in all 5561 marker-free accepted entries", 66: "constant 0x00 in all 5561 marker-free accepted entries", 67: "constant 0x00 in all 5561 marker-free accepted entries", 71: "constant 0x00 in all 5561 marker-free accepted entries", 77: "constant 0x00 in all 5561 marker-free accepted entries", 84: "constant 0x00 in all 5561 marker-free accepted entries"},
        (0x53, 93): {},
        (0x53, 95): {77: "zero in all but 2 of 2565 0x53/95 entries; those 2 have the entry tail erased to 0xff from this byte on, so the value is erase fill, not data", 84: "zero in all but 4 of 2565 0x53/95 entries; those 4 have the entry tail erased to 0xff from this byte on, so the value is erase fill, not data", 86: "zero in all but 6 of 2565 0x53/95 entries; those 6 have the entry tail erased to 0xff from this byte on, so the value is erase fill, not data", 87: "zero in all but 7 of 2565 0x53/95 entries; those 7 have the entry tail erased to 0xff from this byte on, so the value is erase fill, not data", 88: "zero in all but 9 of 2565 0x53/95 entries; those 9 have the entry tail erased to 0xff from this byte on, so the value is erase fill, not data", 89: "zero in all but 10 of 2565 0x53/95 entries; those 10 have the entry tail erased to 0xff from this byte on, so the value is erase fill, not data", 90: "zero in all but 12 of 2565 0x53/95 entries; those 12 have the entry tail erased to 0xff from this byte on, so the value is erase fill, not data", 91: "zero in all but 13 of 2565 0x53/95 entries; those 13 have the entry tail erased to 0xff from this byte on, so the value is erase fill, not data", 92: "zero in all but 14 of 2565 0x53/95 entries; those 14 have the entry tail erased to 0xff from this byte on, so the value is erase fill, not data", 93: "zero in all but 14 of 2565 0x53/95 entries; those 14 have the entry tail erased to 0xff from this byte on, so the value is erase fill, not data", 94: "zero in all but 14 of 2565 0x53/95 entries; those 14 have the entry tail erased to 0xff from this byte on, so the value is erase fill, not data", 6: "constant 0x00 in all 2695 marker-free accepted entries", 7: "constant 0x00 in all 2695 marker-free accepted entries", 8: "constant 0x00 in all 2695 marker-free accepted entries", 9: "constant 0x00 in all 2695 marker-free accepted entries", 11: "constant 0x00 in all 2695 marker-free accepted entries", 12: "constant 0x00 in all 2695 marker-free accepted entries", 13: "constant 0x00 in all 2695 marker-free accepted entries", 15: "constant 0x00 in all 2695 marker-free accepted entries", 16: "constant 0x00 in all 2695 marker-free accepted entries", 17: "constant 0x00 in all 2695 marker-free accepted entries", 19: "constant 0x00 in all 2695 marker-free accepted entries", 20: "constant 0x00 in all 2695 marker-free accepted entries", 21: "constant 0x00 in all 2695 marker-free accepted entries", 25: "constant 0x00 in all 2695 marker-free accepted entries", 32: "constant 0x00 in all 2695 marker-free accepted entries", 33: "constant 0x00 in all 2695 marker-free accepted entries", 47: "constant 0x00 in all 2695 marker-free accepted entries", 49: "constant 0x00 in all 2695 marker-free accepted entries", 50: "constant 0x00 in all 2695 marker-free accepted entries", 51: "constant 0x00 in all 2695 marker-free accepted entries", 57: "constant 0x00 in all 2695 marker-free accepted entries", 58: "constant 0x00 in all 2695 marker-free accepted entries", 59: "constant 0x00 in all 2695 marker-free accepted entries", 61: "constant 0x00 in all 2695 marker-free accepted entries", 62: "constant 0x00 in all 2695 marker-free accepted entries", 63: "constant 0x00 in all 2695 marker-free accepted entries"},
        (0x53, 99): {6: "constant 0x00 in all 4686 marker-free accepted entries", 7: "constant 0x00 in all 4686 marker-free accepted entries", 8: "constant 0x00 in all 4686 marker-free accepted entries", 9: "constant 0x00 in all 4686 marker-free accepted entries", 10: "constant 0x00 in all 4686 marker-free accepted entries", 11: "constant 0x00 in all 4686 marker-free accepted entries", 12: "constant 0x00 in all 4686 marker-free accepted entries", 13: "constant 0x00 in all 4686 marker-free accepted entries", 15: "constant 0x00 in all 4686 marker-free accepted entries", 16: "constant 0x00 in all 4686 marker-free accepted entries", 17: "constant 0x00 in all 4686 marker-free accepted entries", 19: "constant 0x00 in all 4686 marker-free accepted entries", 20: "constant 0x00 in all 4686 marker-free accepted entries", 21: "constant 0x00 in all 4686 marker-free accepted entries", 25: "constant 0x00 in all 4686 marker-free accepted entries", 32: "constant 0x00 in all 4686 marker-free accepted entries", 33: "constant 0x00 in all 4686 marker-free accepted entries", 47: "constant 0x00 in all 4686 marker-free accepted entries", 49: "constant 0x00 in all 4686 marker-free accepted entries", 50: "constant 0x00 in all 4686 marker-free accepted entries", 51: "constant 0x00 in all 4686 marker-free accepted entries", 57: "constant 0x00 in all 4686 marker-free accepted entries", 58: "constant 0x00 in all 4686 marker-free accepted entries", 59: "constant 0x00 in all 4686 marker-free accepted entries", 61: "constant 0x00 in all 4686 marker-free accepted entries", 62: "constant 0x00 in all 4686 marker-free accepted entries", 63: "constant 0x00 in all 4686 marker-free accepted entries", 65: "constant 0x00 in all 4686 marker-free accepted entries", 66: "constant 0x00 in all 4686 marker-free accepted entries", 67: "constant 0x00 in all 4686 marker-free accepted entries", 69: "constant 0x00 in all 4686 marker-free accepted entries", 70: "constant 0x00 in all 4686 marker-free accepted entries", 71: "constant 0x00 in all 4686 marker-free accepted entries", 75: "constant 0x00 in all 4686 marker-free accepted entries", 81: "constant 0x00 in all 4686 marker-free accepted entries", 88: "constant 0x00 in all 4686 marker-free accepted entries", 90: "constant 0x00 in all 4686 marker-free accepted entries", 91: "constant 0x00 in all 4686 marker-free accepted entries", 92: "constant 0x00 in all 4686 marker-free accepted entries", 93: "constant 0x00 in all 4686 marker-free accepted entries", 94: "constant 0x00 in all 4686 marker-free accepted entries", 95: "constant 0x00 in all 4686 marker-free accepted entries", 96: "constant 0x00 in all 4686 marker-free accepted entries", 97: "constant 0x00 in all 4686 marker-free accepted entries", 98: "constant 0x00 in all 4686 marker-free accepted entries"},
    }
    # Absolute layouts for the decoders whose fields are not tag-relative:
    # (message_type, length) -> ((start, stop, kind, label), ...).
    PAYLOAD_LAYOUT_TABLE = {
        (0xf, 10): (
            (0, 2, 'unknown', 'not understood yet'),
            (2, 3, 'field', 'balance_resistors_active'),
            (3, 5, 'field', 'voltage_low_cell_volts'),
            (5, 7, 'field', 'voltage_high_cell_volts'),
            (7, 9, 'field', 'voltage_balance_mv'),
            (9, 10, 'field', 'bms_temp_celsius'),
        ),
        (0x49, 31): (
            (0, 4, 'field', 'subsecond_us'),
            (4, 5, 'field', 'sequence'),
            (5, 6, 'field', 'marker'),
            (6, 10, 'field', 'charging_target_mv'),
            (10, 12, 'unknown', 'not understood yet (EVSE pilot current per the datasheet)'),
            (12, 13, 'field', 'charge_target_pct'),
            (13, 15, 'unknown', 'not understood yet (charger output current per the datasheet)'),
            (15, 19, 'field', 'charge_current_a'),
            (19, 20, 'field', 'evse_disconnect_flags'),
            (20, 21, 'field', 'schedule_charge_enabled'),
            (21, 25, 'field', 'schedule windows'),
            (25, 26, 'field', 'charging_enabled'),
            (26, 27, 'field', 'evse_allowed_current_a'),
            (27, 31, 'field', 'hard_charge_target_mv'),
        ),
        (0x26, 6): (
            (0, 2, 'field', 'motor_temp_celsius'),
            (2, 4, 'field', 'controller_temp_celsius'),
            (4, 6, 'unknown', 'not understood yet'),
        ),
        (0x4b, 39): (
            (0, 4, 'field', 'subsecond_us'),
            (4, 5, 'field', 'sequence'),
            (5, 6, 'field', 'marker'),
            (6, 7, 'field', 'entry_error_flags'),
            (7, 10, 'reserved', 'constant 0x00 in all 981 accepted entries'),
            (10, 11, 'field', 'sensor_read_failures'),
            (11, 12, 'field', 'pack_voltage_unreadable'),
            (12, 14, 'reserved', 'constant 0x00 in all 981 accepted entries'),
            (14, 16, 'field', 'voltage_low_cell_volts'),
            (16, 18, 'field', 'voltage_unloaded_cell_volts'),
            (18, 20, 'field', 'voltage_high_cell_volts'),
            (20, 21, 'field', 'state_of_charge_percent'),
            (21, 25, 'field', 'battery_current_amps'),
            (25, 26, 'field', 'temp_fuse_c'),
            (26, 30, 'field', 'pack_io_control_flags'),
            (30, 31, 'field', 'bms_faults'),
            (31, 38, 'unknown', 'not understood yet (not constant in this variant)'),
            (38, 39, 'field', 'bms_state'),
        ),
        (0x4b, 43): (
            (0, 4, 'field', 'subsecond_us'),
            (4, 5, 'field', 'sequence'),
            (5, 6, 'field', 'marker'),
            (6, 10, 'reserved', 'constant 0x00 in all 57986 marker-free accepted entries'),
            (10, 11, 'field', 'sensor_read_failures'),
            (11, 12, 'field', 'pack_voltage_unreadable'),
            (12, 14, 'reserved', 'constant 0x00 in all 57986 marker-free accepted entries'),
            (14, 16, 'field', 'voltage_low_cell_volts'),
            (16, 18, 'field', 'voltage_unloaded_cell_volts'),
            (18, 20, 'field', 'voltage_high_cell_volts'),
            (20, 21, 'field', 'state_of_charge_percent'),
            (21, 25, 'field', 'battery_current_amps'),
            (25, 26, 'field', 'temp_fuse_c'),
            (26, 30, 'field', 'pack_io_control_flags'),
            (30, 31, 'field', 'bms_faults'),
            (31, 38, 'reserved', 'constant 0x00 in all 55652 of 79797 entries that no page marker (whole, or its first 2-3 bytes at the end of the payload) or 0xff erase fill touches; every other value is such damage'),
            (38, 39, 'field', 'bms_state'),
            (39, 42, 'field', 'pack_voltage_volts'),
            (42, 43, 'reserved', 'constant 0x00 in all 55652 of 79797 entries that no page marker (whole, or its first 2-3 bytes at the end of the payload) or 0xff erase fill touches; every other value is such damage'),
        ),
        (0x4b, 45): (
            (0, 4, 'field', 'subsecond_us'),
            (4, 5, 'field', 'sequence'),
            (5, 6, 'field', 'marker'),
            (6, 10, 'reserved', 'constant 0x00 in all 38405 marker-free accepted entries'),
            (10, 11, 'field', 'sensor_read_failures'),
            (11, 12, 'field', 'pack_voltage_unreadable'),
            (12, 14, 'reserved', 'constant 0x00 in all 38405 marker-free accepted entries'),
            (14, 16, 'field', 'voltage_low_cell_volts'),
            (16, 18, 'field', 'voltage_unloaded_cell_volts'),
            (18, 20, 'field', 'voltage_high_cell_volts'),
            (20, 21, 'field', 'state_of_charge_percent'),
            (21, 25, 'field', 'battery_current_amps'),
            (25, 26, 'field', 'temp_fuse_c'),
            (26, 30, 'field', 'pack_io_control_flags'),
            (30, 31, 'field', 'bms_faults'),
            (31, 38, 'reserved', 'constant 0x00 in all 38405 marker-free accepted entries'),
            (38, 39, 'field', 'bms_state'),
            (39, 42, 'field', 'pack_voltage_volts'),
            (42, 43, 'reserved', 'constant 0x00 in all 38405 marker-free accepted entries'),
            (43, 44, 'field', 'lowest_cell_index'),
            (44, 45, 'field', 'highest_cell_index'),
        ),
        (0x4b, 46): (
            (0, 4, 'field', 'subsecond_us'),
            (4, 5, 'field', 'sequence'),
            (5, 6, 'field', 'marker'),
            (6, 7, 'field', 'error_flags'),
            (7, 10, 'reserved', 'constant 0x00 in all 5405 marker-free accepted entries'),
            (10, 11, 'unknown', 'not understood yet'),
            (11, 14, 'reserved', 'constant 0x00 in all 5405 marker-free accepted entries'),
            (14, 18, 'field', 'dc_bus_voltage_volts'),
            (18, 22, 'unknown', 'not understood yet'),
            (22, 26, 'field', 'motor_rpm'),
            (26, 27, 'field', 'state_of_charge_percent'),
            (27, 31, 'field', 'pack_voltage_volts'),
            (31, 35, 'field', 'battery_current_amps'),
            (35, 39, 'field', 'state'),
            (39, 40, 'reserved', 'constant 0x00 in all 5405 marker-free accepted entries'),
            (40, 44, 'field', 'speed_kmh'),
            (44, 46, 'field', 'range_km'),
        ),
        (0x4c, 55): (
            (0, 4, 'field', 'subsecond_us'),
            (4, 5, 'field', 'sequence'),
            (5, 6, 'field', 'marker'),
            (6, 14, 'unknown', 'not understood yet (only 5 entries seen, too few to call constant)'),
            (14, 15, 'field', 'sensor_read_failures'),
            (15, 18, 'unknown', 'not understood yet (only 5 entries seen, too few to call constant)'),
            (18, 20, 'field', 'voltage_low_cell_volts'),
            (20, 22, 'field', 'voltage_unloaded_cell_volts'),
            (22, 24, 'field', 'voltage_high_cell_volts'),
            (24, 25, 'field', 'state_of_charge_percent'),
            (25, 29, 'field', 'battery_current_amps'),
            (29, 30, 'field', 'temp_fuse_c'),
            (30, 34, 'field', 'pack_io_control_flags'),
            (34, 35, 'field', 'bms_faults'),
            (35, 42, 'unknown', 'not understood yet (only 5 entries seen, too few to call constant)'),
            (42, 43, 'field', 'bms_state'),
            (43, 55, 'unknown', 'not understood yet: from here the record does not line up with the full-length record'),
        ),
        (0x4c, 61): (
            (0, 4, 'field', 'subsecond_us'),
            (4, 5, 'field', 'sequence'),
            (5, 6, 'field', 'marker'),
            (6, 14, 'reserved', 'constant 0x00 in all 2638 marker-free accepted entries'),
            (14, 15, 'field', 'sensor_read_failures'),
            (15, 18, 'reserved', 'constant 0x00 in all 2638 marker-free accepted entries'),
            (18, 20, 'field', 'voltage_low_cell_volts'),
            (20, 22, 'field', 'voltage_unloaded_cell_volts'),
            (22, 24, 'field', 'voltage_high_cell_volts'),
            (24, 25, 'field', 'state_of_charge_percent'),
            (25, 29, 'field', 'battery_current_amps'),
            (29, 30, 'field', 'temp_fuse_c'),
            (30, 34, 'field', 'pack_io_control_flags'),
            (34, 35, 'field', 'bms_faults'),
            (35, 42, 'reserved', 'constant 0x00 in all 2638 marker-free accepted entries'),
            (42, 43, 'field', 'bms_state'),
            (43, 46, 'field', 'pack_voltage_volts'),
            (46, 47, 'reserved', 'constant 0x00 in all 2638 marker-free accepted entries'),
            (47, 48, 'field', 'min_cell_temp_c'),
            (48, 49, 'field', 'max_cell_temp_c'),
            (49, 50, 'field', 'soc_meas_disch_pct'),
            (50, 52, 'field', 'max_disch_amps'),
            (52, 54, 'field', 'max_chg_amps'),
            (54, 58, 'field', 'adj_pack_cap_mah'),
            (58, 59, 'unknown', 'not understood yet'),
            (59, 61, 'field', 'cell_imbalance_mv'),
        ),
        (0x4c, 63): (
            (0, 4, 'field', 'subsecond_us'),
            (4, 5, 'field', 'sequence'),
            (5, 6, 'field', 'marker'),
            (6, 14, 'reserved', 'constant 0x00 in all 2638 marker-free accepted entries'),
            (14, 15, 'field', 'sensor_read_failures'),
            (15, 18, 'reserved', 'constant 0x00 in all 2638 marker-free accepted entries'),
            (18, 20, 'field', 'voltage_low_cell_volts'),
            (20, 22, 'field', 'voltage_unloaded_cell_volts'),
            (22, 24, 'field', 'voltage_high_cell_volts'),
            (24, 25, 'field', 'state_of_charge_percent'),
            (25, 29, 'field', 'battery_current_amps'),
            (29, 30, 'field', 'temp_fuse_c'),
            (30, 34, 'field', 'pack_io_control_flags'),
            (34, 35, 'field', 'bms_faults'),
            (35, 42, 'reserved', 'constant 0x00 in all 2638 marker-free accepted entries'),
            (42, 43, 'field', 'bms_state'),
            (43, 46, 'field', 'pack_voltage_volts'),
            (46, 47, 'reserved', 'constant 0x00 in all 2638 marker-free accepted entries'),
            (47, 48, 'field', 'lowest_cell_index'),
            (48, 49, 'field', 'highest_cell_index'),
            (49, 50, 'field', 'min_cell_temp_c'),
            (50, 51, 'field', 'max_cell_temp_c'),
            (51, 52, 'field', 'soc_meas_disch_pct'),
            (52, 54, 'field', 'max_disch_amps'),
            (54, 56, 'field', 'max_chg_amps'),
            (56, 60, 'field', 'adj_pack_cap_mah'),
            (60, 61, 'unknown', 'not understood yet'),
            (61, 63, 'field', 'cell_imbalance_mv'),
        ),
        (0x4c, 77): (
            (0, 4, 'field', 'subsecond_us'),
            (4, 5, 'field', 'sequence'),
            (5, 6, 'field', 'marker'),
            (6, 7, 'field', 'error_flags'),
            (7, 10, 'reserved', 'constant 0x00 in all 334 marker-free accepted entries'),
            (10, 15, 'unknown', 'not understood yet'),
            (15, 18, 'reserved', 'constant 0x00 in all 334 marker-free accepted entries'),
            (18, 22, 'field', 'dc_bus_voltage_volts'),
            (22, 26, 'unknown', 'not understood yet'),
            (26, 30, 'field', 'motor_rpm'),
            (30, 31, 'field', 'state_of_charge_percent'),
            (31, 35, 'field', 'pack_voltage_volts'),
            (35, 39, 'field', 'battery_current_amps'),
            (39, 43, 'field', 'state'),
            (43, 44, 'reserved', 'constant 0x00 in all 334 marker-free accepted entries'),
            (44, 48, 'field', 'speed_kmh'),
            (48, 50, 'field', 'range_km'),
            (50, 54, 'unknown', 'not understood yet'),
            (54, 58, 'field', 'ambient_temperature_c'),
            (58, 62, 'field', 'motor_temp_c'),
            (62, 66, 'field', 'inverter_temp_c'),
            (66, 70, 'field', 'pack_temperature_warmest_c'),
            (70, 74, 'field', 'pack_temperature_coldest_c'),
            (74, 75, 'field', 'num_can_modules'),
            (75, 76, 'reserved', 'constant 0x01 in all 334 marker-free accepted entries'),
            (76, 77, 'field', 'odometer_low_byte'),
        ),
        (0x4d, 63): (
            (0, 4, 'field', 'subsecond_us'),
            (4, 5, 'field', 'sequence'),
            (5, 6, 'field', 'marker'),
            (6, 15, 'reserved', 'constant 0x00 in all 286 accepted entries'),
            (15, 16, 'unknown', 'not understood yet'),
            (16, 18, 'reserved', 'constant 0x00 in all 286 accepted entries'),
            (18, 19, 'field', 'sensor_read_failures'),
            (19, 20, 'unknown', 'not understood yet'),
            (20, 22, 'reserved', 'constant 0x00 in all 286 accepted entries'),
            (22, 24, 'field', 'voltage_low_cell_volts'),
            (24, 26, 'field', 'voltage_unloaded_cell_volts'),
            (26, 28, 'field', 'voltage_high_cell_volts'),
            (28, 29, 'field', 'state_of_charge_percent'),
            (29, 33, 'field', 'battery_current_amps'),
            (33, 34, 'field', 'temp_fuse_c'),
            (34, 38, 'field', 'pack_io_control_flags'),
            (38, 39, 'field', 'bms_faults'),
            (39, 46, 'unknown', 'not understood yet (not constant in this variant)'),
            (46, 47, 'field', 'bms_state'),
            (47, 63, 'unknown', 'not understood yet: from here the record does not line up with the full-length record'),
        ),
        (0x4d, 69): (
            (0, 4, 'field', 'subsecond_us'),
            (4, 5, 'field', 'sequence'),
            (5, 6, 'field', 'marker'),
            (6, 15, 'reserved', 'constant 0x00 in all 9334 marker-free accepted entries'),
            (15, 16, 'unknown', 'not understood yet'),
            (16, 18, 'reserved', 'constant 0x00 in all 9334 marker-free accepted entries'),
            (18, 19, 'field', 'sensor_read_failures'),
            (19, 20, 'field', 'pack_voltage_unreadable'),
            (20, 22, 'reserved', 'constant 0x00 in all 9334 marker-free accepted entries'),
            (22, 24, 'field', 'voltage_low_cell_volts'),
            (24, 26, 'field', 'voltage_unloaded_cell_volts'),
            (26, 28, 'field', 'voltage_high_cell_volts'),
            (28, 29, 'field', 'state_of_charge_percent'),
            (29, 33, 'field', 'battery_current_amps'),
            (33, 34, 'field', 'temp_fuse_c'),
            (34, 38, 'field', 'pack_io_control_flags'),
            (38, 39, 'field', 'bms_faults'),
            (39, 46, 'reserved', 'constant 0x00 in all 9334 marker-free accepted entries'),
            (46, 47, 'field', 'bms_state'),
            (47, 50, 'field', 'pack_voltage_volts'),
            (50, 51, 'reserved', 'constant 0x00 in all 9334 marker-free accepted entries'),
            (51, 52, 'field', 'min_cell_temp_c'),
            (52, 53, 'field', 'max_cell_temp_c'),
            (53, 54, 'field', 'soc_meas_disch_pct'),
            (54, 56, 'field', 'max_disch_amps'),
            (56, 58, 'field', 'max_chg_amps'),
            (58, 62, 'field', 'adj_pack_cap_mah'),
            (62, 63, 'unknown', 'not understood yet'),
            (63, 65, 'field', 'cell_imbalance_mv'),
            (65, 69, 'field', 'est_pack_cap_mah'),
        ),
        (0x4d, 71): (
            (0, 4, 'field', 'subsecond_us'),
            (4, 5, 'field', 'sequence'),
            (5, 6, 'field', 'marker'),
            (6, 15, 'reserved', 'constant 0x00 in all 6421 marker-free accepted entries'),
            (15, 16, 'unknown', 'not understood yet'),
            (16, 18, 'reserved', 'constant 0x00 in all 6421 marker-free accepted entries'),
            (18, 19, 'field', 'sensor_read_failures'),
            (19, 20, 'field', 'pack_voltage_unreadable'),
            (20, 22, 'reserved', 'constant 0x00 in all 6421 marker-free accepted entries'),
            (22, 24, 'field', 'voltage_low_cell_volts'),
            (24, 26, 'field', 'voltage_unloaded_cell_volts'),
            (26, 28, 'field', 'voltage_high_cell_volts'),
            (28, 29, 'field', 'state_of_charge_percent'),
            (29, 33, 'field', 'battery_current_amps'),
            (33, 34, 'field', 'temp_fuse_c'),
            (34, 38, 'field', 'pack_io_control_flags'),
            (38, 39, 'field', 'bms_faults'),
            (39, 46, 'reserved', 'constant 0x00 in all 6421 marker-free accepted entries'),
            (46, 47, 'field', 'bms_state'),
            (47, 50, 'field', 'pack_voltage_volts'),
            (50, 51, 'reserved', 'constant 0x00 in all 6421 marker-free accepted entries'),
            (51, 52, 'field', 'lowest_cell_index'),
            (52, 53, 'field', 'highest_cell_index'),
            (53, 54, 'field', 'min_cell_temp_c'),
            (54, 55, 'field', 'max_cell_temp_c'),
            (55, 56, 'field', 'soc_meas_disch_pct'),
            (56, 58, 'field', 'max_disch_amps'),
            (58, 60, 'field', 'max_chg_amps'),
            (60, 64, 'field', 'adj_pack_cap_mah'),
            (64, 65, 'unknown', 'not understood yet'),
            (65, 67, 'field', 'cell_imbalance_mv'),
            (67, 71, 'field', 'est_pack_cap_mah'),
        ),
        (0x4d, 89): (
            (0, 4, 'field', 'subsecond_us'),
            (4, 5, 'field', 'sequence'),
            (5, 6, 'field', 'marker'),
            (6, 7, 'field', 'error_flags'),
            (7, 10, 'reserved', 'constant 0x00 in all 304 marker-free accepted entries'),
            (10, 19, 'unknown', 'not understood yet'),
            (19, 22, 'reserved', 'constant 0x00 in all 304 marker-free accepted entries'),
            (22, 26, 'field', 'dc_bus_voltage_volts'),
            (26, 30, 'unknown', 'not understood yet'),
            (30, 34, 'field', 'motor_rpm'),
            (34, 35, 'field', 'state_of_charge_percent'),
            (35, 39, 'field', 'pack_voltage_volts'),
            (39, 43, 'field', 'battery_current_amps'),
            (43, 47, 'field', 'state'),
            (47, 48, 'reserved', 'constant 0x00 in all 304 marker-free accepted entries'),
            (48, 52, 'field', 'speed_kmh'),
            (52, 54, 'field', 'range_km'),
            (54, 58, 'unknown', 'not understood yet'),
            (58, 62, 'field', 'ambient_temperature_c'),
            (62, 66, 'field', 'motor_temp_c'),
            (66, 70, 'field', 'inverter_temp_c'),
            (70, 74, 'field', 'pack_temperature_warmest_c'),
            (74, 78, 'field', 'pack_temperature_coldest_c'),
            (78, 80, 'reserved', 'constant 0x01 in all 304 marker-free accepted entries'),
            (80, 81, 'field', 'odometer_low_byte'),
            (81, 89, 'reserved', 'constant 0x00 in all 304 marker-free accepted entries'),
        ),
        (0x4e, 58): (
            (0, 4, 'field', 'subsecond_us'),
            (4, 5, 'field', 'sequence'),
            (5, 6, 'field', 'marker'),
            (6, 10, 'unknown', 'not understood yet (too few entries to test)'),
            (10, 31, 'field', 'build_date'),
            (31, 52, 'unknown', 'not understood yet (too few entries to test)'),
            (52, 58, 'field', 'flash_bank'),
        ),
        (0x4e, 60): (
            (0, 4, 'field', 'subsecond_us'),
            (4, 5, 'field', 'sequence'),
            (5, 6, 'field', 'marker'),
            (6, 10, 'unknown', 'not understood yet (too few entries to test)'),
            (10, 31, 'field', 'build_date'),
            (31, 44, 'unknown', 'not understood yet (too few entries to test)'),
            (44, 50, 'field', 'flash_bank'),
            (50, 58, 'field', 'build_number'),
            (58, 60, 'unknown', 'not understood yet (too few entries to test)'),
        ),
        (0x54, 22): (
            (0, 4, 'field', 'subsecond_us'),
            (4, 5, 'field', 'sequence'),
            (5, 6, 'field', 'marker'),
            (6, 10, 'field', 'torque_nm'),
            (10, 14, 'field', 'torque_demand_percent'),
            (14, 18, 'field', 'filtered_motor_power_raw'),
            (18, 22, 'field', 'discharge_power_limit_watts'),
        ),
    }

    # 0x48: one 49-byte charger record (offsets within the record)
    CHARGER_RECORD_LAYOUT = (
        (0, 10, 'field', 'chargers.name'),
        (10, 12, 'field', 'chargers.flags'),
        (12, 16, 'field', 'chargers.dc_output_mv'),
        (16, 18, 'field', 'chargers.dc_current_a'),
        (18, 20, 'field', 'chargers.max_charge_current_a'),
        (20, 24, 'field', 'chargers.max_charge_voltage_mv'),
        (24, 25, 'field', 'chargers.cmd_in_a'),
        (25, 26, 'field', 'chargers.charger_variant'),
        (26, 27, 'field', 'chargers.ac_volts_v'),
        (27, 29, 'field', 'chargers.ac_current_a'),
        (29, 30, 'field', 'chargers.hertz'),
        (30, 31, 'field', 'chargers.temp_c'),
        (31, 32, 'field', 'chargers.id'),
        (32, 34, 'field', 'chargers.version'),
        (34, 38, 'field', 'chargers.serial_number'),
        (38, 40, 'field', 'chargers.status_code'),
        (40, 44, 'field', 'chargers.setpt_voltage_mv'),
        (44, 46, 'field', 'chargers.setpt_current_a'),
        (46, 48, 'field', 'chargers.setpt_ac_input_a'),
        (48, 49, 'field', 'chargers.en_flag'),
    )

    @classmethod
    def _segments(cls, kinds, labels):
        """Run-length encode per-offset (kind, label) into segments."""
        out = []
        for i, kl in enumerate(zip(kinds, labels)):
            if out and out[-1][2] == kl[0] and out[-1][3] == kl[1]:
                out[-1] = (out[-1][0], i + 1, kl[0], kl[1])
            else:
                out.append((i, i + 1, kl[0], kl[1]))
        return tuple(out)

    @classmethod
    def payload_layout(cls, message_type, length):
        """Declared byte layout of a raw_hex-keeping decoder for one payload
        length, or None (see the block comment above)."""
        key = (message_type, length)
        cache = cls.__dict__.get('_PAYLOAD_LAYOUT_CACHE')
        if cache is None:
            cache = {}
            cls._PAYLOAD_LAYOUT_CACHE = cache
        if key in cache:
            return cache[key]
        layout = None
        if message_type in (0x51, 0x52, 0x53):
            layout = cls._telemetry_layout(message_type, length)
        elif message_type == 0x48 and length >= cls.CHARGER_RECORD_OFFSET + cls.CHARGER_RECORD_LEN \
                and (length - cls.CHARGER_RECORD_OFFSET) % cls.CHARGER_RECORD_LEN == 0:
            layout = cls._charger_layout(length)
        elif key in cls.PAYLOAD_LAYOUT_TABLE:
            layout = cls.PAYLOAD_LAYOUT_TABLE[key]
        cache[key] = layout
        return layout

    @classmethod
    def _telemetry_layout(cls, message_type, length):
        if message_type == 0x51:
            if length not in cls.VEHICLE_STATE_TELEMETRY_LENGTHS:
                return None
            tag = 35
        else:
            tier, lengths, tag = cls.TELEMETRY_TIERS[message_type]
            if length not in lengths:
                return None
        kinds = [cls.LAYOUT_UNKNOWN] * length
        labels = ['not understood yet'] * length
        def paint(start, width, name):
            for i in range(start, start + width):
                if 0 <= i < length:
                    kinds[i] = cls.LAYOUT_FIELD
                    labels[i] = name
        for start, width, name in cls.TELEMETRY_LAYOUT_PREFIX:
            paint(start, width, name)
        for rel, width, name in cls.TELEMETRY_LAYOUT_REL:
            paint(tag + rel, width, name)
        for field, offset in cls.TELEMETRY_TAIL_FIELDS.get((message_type, length), {}).items():
            width, name = cls.TELEMETRY_TAIL_WIDTHS[field]
            paint(tag + offset, width, name)
        for rel, name in cls.TELEMETRY_TIER_FLAG_FIELDS.get((message_type, length), {}).items():
            paint(tag + rel, 1, name)
        if (message_type, length) in cls.TELEMETRY_COLDEST_REPEAT:
            paint(tag + cls.TELEMETRY_COLDEST_REPEAT[(message_type, length)], 1, 'bms_lowest_dis_allow')
        for offset, evidence in cls.TELEMETRY_RESERVED_BYTES.get((message_type, length), {}).items():
            if kinds[offset] == cls.LAYOUT_UNKNOWN:
                kinds[offset] = cls.LAYOUT_RESERVED
                labels[offset] = evidence
        return cls._segments(kinds, labels)

    @classmethod
    def _charger_layout(cls, length):
        """0x48: the 6-byte prefix, then one 49-byte record per charger."""
        kinds, labels = [], []
        for name in ('subsecond_us', 'subsecond_us', 'subsecond_us', 'subsecond_us', 'sequence', 'marker'):
            kinds.append(cls.LAYOUT_FIELD)
            labels.append(name)
        for _ in range((length - cls.CHARGER_RECORD_OFFSET) // cls.CHARGER_RECORD_LEN):
            for start, stop, kind, label in cls.CHARGER_RECORD_LAYOUT:
                kinds += [kind] * (stop - start)
                labels += [label] * (stop - start)
        return cls._segments(kinds, labels)


    @classmethod
    def telemetry_pack_fields(cls, x, tag_offset):
        """SOC, pack voltage and battery current for types 0x51 / 0x52 / 0x53
        (u8 at tag-9, u32 LE mV at tag-8, i32 LE mA at tag-4). Pack voltage
        and battery current are None when the BMS validity group (flag byte at
        tag-25, mask TELEMETRY_BMS_FLAG_MASK) says the BMS is not reporting:
        in every such entry both read zero, so the zero is a marker, not a
        measurement (analysis/gen3_page_claims.md, Phase 3 Part 2b; 43,356 of
        82,840 entries). Before this change that zero was exposed raw. SOC is
        None under the same flag: the SOC comes from the BMS, so while the
        BMS is not reporting it is 0 (PWSU, WAIT) or the last value from
        before (mostly HIB), not a reading. Returns (soc, volts, amps,
        conditions fragment)."""
        flags = BinaryTools.unpack('uint8', x, tag_offset - 25)
        if flags & cls.TELEMETRY_BMS_FLAG_MASK:
            soc = volts = amps = None
        else:
            soc = BinaryTools.unpack('uint8', x, tag_offset - 9)
            volts = BinaryTools.unpack('uint32', x, tag_offset - 8) / 1000.0
            amps = BinaryTools.unpack('int32', x, tag_offset - 4) / 1000.0
        soc_text = 'n/a' if soc is None else soc
        v_text = 'n/a' if volts is None else f'{volts:.3f}'
        i_text = 'n/a' if amps is None else f'{amps:.3f}'
        return soc, volts, amps, f'SOC:{soc_text}%, Vpack:{v_text}V, I:{i_text}A'

    # DC bus current unit by MBB firmware revision (John Myers' (atomicdog)
    # Gen3 datasheet, firmware-sourced): 0.1 mA through rev 11, mA from rev
    # 14. Rev 12-13 are not stated; the only rev 13 entries in the file set
    # (one file, no riding) cannot tell the units apart, so they keep mA, as
    # do entries whose revision is unknown. From rev 14 the mA reading
    # matches the pack current while riding (median ratio about 1.1).
    TELEMETRY_DC_BUS_TENTH_MA_MAX_REV = 11

    @classmethod
    def telemetry_dc_bus_current_divisor(cls, entry_rev):
        """Raw DC bus current counts per ampere for the revision an entry
        was written under (see TELEMETRY_DC_BUS_TENTH_MA_MAX_REV)."""
        if isinstance(entry_rev, int) and entry_rev <= cls.TELEMETRY_DC_BUS_TENTH_MA_MAX_REV:
            return 10000.0
        return 1000.0

    @classmethod
    def telemetry_temperature(cls, x, offset, limit, scale=1.0):
        """A temperature stored as a little-endian int32 whose real range is
        -limit .. limit-1 (before scaling); None when the word is outside it,
        which only happens in entries whose tail was erased or overwritten."""
        value = BinaryTools.unpack('int32', x, offset)
        if not -limit <= value < limit:
            return None
        return value / scale if scale != 1.0 else value

    @classmethod
    def telemetry_flag_map_is_shifted(cls, status_flags, entry_rev):
        """True when an entry's status and temp_flags bytes use the rev 13-17
        bit map (the rev 18+ map shifted up one bit). A set status bit that
        occurs in only one map decides; otherwise the firmware revision the
        entry was written under decides (rev 18+ map when it is unknown)."""
        rev18 = status_flags & cls.TELEMETRY_STATUS_REV18_ONLY_BITS
        rev13 = status_flags & cls.TELEMETRY_STATUS_REV13_17_ONLY_BITS
        if rev13 and not rev18:
            return True
        if rev18 and not rev13:
            return False
        return entry_rev is not None and 13 <= entry_rev <= 17

    @classmethod
    def telemetry_ambient(cls, raw, shifted_map, entry_rev, x100_seen_earlier):
        """Ambient temperature in C from the raw tag+9 word, or None.

        The unit depends on the MBB firmware that wrote the entry: C x 100 on
        rev 13-17 and 20+, plain C on rev 18-19. A file's header revision is
        the one at download time, so older entries in the same file can come
        from an earlier revision (entry_rev already accounts for 0x4E firmware
        updates in the file). The rule, per entry:
          - a raw value outside TELEMETRY_AMBIENT_PLAIN_RANGE is C x 100 on
            any firmware;
          - inside it, the rev 13-17 bit map or rev 13-17 means C x 100, and
            rev 18-19 means plain C;
          - inside it on rev 20+, C x 100 when the same file already holds an
            earlier C x 100 reading with no 0x4E downgrade to rev 18-19 in
            between; otherwise the entry may be an older rev 18-19 entry and
            the scale is not settled, so the value is withheld (None).
        A scaled value outside TELEMETRY_AMBIENT_PLAUSIBLE_C is withheld too.
        """
        if raw is None:
            return None
        low, high = cls.TELEMETRY_AMBIENT_PLAIN_RANGE
        if not low <= raw <= high:
            value = raw / 100.0
        elif shifted_map or (entry_rev is not None and 13 <= entry_rev <= 17):
            value = raw / 100.0
        elif entry_rev in cls.TELEMETRY_AMBIENT_PLAIN_REVS:
            value = float(raw)
        elif entry_rev is not None and entry_rev >= 20 and x100_seen_earlier:
            value = raw / 100.0
        else:
            return None
        low, high = cls.TELEMETRY_AMBIENT_PLAUSIBLE_C
        if not low <= value <= high:
            return None
        return value

    @classmethod
    def telemetry_extended_fields(cls, message_type, x, tag_offset, firmware=None, timestamp=None):
        """Decode the DC bus, RPM, temperature, validity and tail fields that
        types 0x51 / 0x52 / 0x53 share. Returns (structured_data updates,
        conditions fragment). Fields the controller group flags as not
        reporting are None rather than zero, and so is a temperature whose
        temp_flags bit is set.

        firmware is the file's Gen3TelemetryFirmware and timestamp the
        entry's raw timestamp; together they give the firmware revision the
        entry was written under. Without them that revision is unknown."""
        flags = BinaryTools.unpack('uint8', x, tag_offset - 25)
        controller_ok = not (flags & cls.TELEMETRY_CONTROLLER_FLAG_MASK)
        bms_ok = not (flags & cls.TELEMETRY_BMS_FLAG_MASK)

        def ctl(value):
            return value if controller_ok else None

        if firmware is not None and timestamp is not None:
            entry_rev = firmware.rev_at(timestamp)
            x100_seen_earlier = firmware.x100_seen_before(timestamp)
        else:
            entry_rev, x100_seen_earlier = None, False
        shifted_map = cls.telemetry_flag_map_is_shifted(flags, entry_rev)
        temp_flags = BinaryTools.unpack('uint8', x, tag_offset + 5)
        failed = {name for bit, name in cls.TELEMETRY_TEMP_FLAG_BITS
                  if temp_flags >> (bit + 1 if shifted_map else bit) & 1}

        def temperature(name, value):
            return None if name in failed else value

        dc_bus_mv = BinaryTools.le_fit(x, tag_offset - 21, 3)
        dc_bus_ma = BinaryTools.unpack('int32', x, tag_offset - 17)
        rpm = BinaryTools.unpack('uint16', x, tag_offset - 13)
        # The five temperatures are signed 32-bit words (tag+9, +13, +17, +21,
        # +25), not narrower fields: whenever a temperature is negative the
        # three bytes above its low byte are 0xff (every negative reading
        # checked, with no counterexample that is not an erased or
        # overwritten entry tail). A word that is not a plausible sign
        # extension (an entry whose tail was erased to 0xff or overwritten by
        # text) is withheld as None.
        ambient_raw = cls.telemetry_temperature(x, tag_offset + 9, 32768)
        ambient = cls.telemetry_ambient(ambient_raw, shifted_map, entry_rev, x100_seen_earlier)
        motor_t = cls.telemetry_temperature(x, tag_offset + 13, 128)
        inverter_t = cls.telemetry_temperature(x, tag_offset + 17, 128)
        pack_warm_t = cls.telemetry_temperature(x, tag_offset + 21, 128)
        pack_cold_t = cls.telemetry_temperature(x, tag_offset + 25, 128)

        data = {
            'motor_controller_data_valid': controller_ok,
            'bms_data_valid': bms_ok,
            'temp_flags': temp_flags,
            'dc_bus_voltage_volts': ctl(none_if_any_none(lambda v: v / 1000.0, dc_bus_mv)),
            'dc_bus_current_amps': ctl(dc_bus_ma / cls.telemetry_dc_bus_current_divisor(entry_rev)),
            'motor_rpm': ctl(rpm),
            'ambient_temperature_c': temperature('ambient_temperature_c', ambient),
            'motor_temp_c': ctl(temperature('motor_temp_c', motor_t)),
            'inverter_temp_c': ctl(temperature('inverter_temp_c', inverter_t)),
            'pack_temperature_warmest_c': temperature('pack_temperature_warmest_c', pack_warm_t),
            'pack_temperature_coldest_c': temperature('pack_temperature_coldest_c', pack_cold_t),
        }

        def fmt(value, spec=''):
            return 'n/a' if value is None else format(value, spec)

        conditions = (
            f"Vdc:{fmt(data['dc_bus_voltage_volts'], '.1f')}V, "
            f"Idc:{fmt(data['dc_bus_current_amps'], '.1f')}A, "
            f"RPM:{fmt(data['motor_rpm'])}, Tamb:{fmt(data['ambient_temperature_c'], '.2f')}C, "
            f"Tmotor:{fmt(data['motor_temp_c'])}C, "
            f"Tinverter:{fmt(data['inverter_temp_c'])}C, "
            f"Tpack:{fmt(data['pack_temperature_warmest_c'])}/{fmt(data['pack_temperature_coldest_c'])}C"
        )

        tail = cls.TELEMETRY_TAIL_FIELDS.get((message_type, len(x)), {})
        if 'aux' in tail:
            aux_uv = BinaryTools.le_fit(x, tag_offset + tail['aux'], 3)
            data['battery_12v_volts'] = none_if_any_none(lambda v: v / 1e6, aux_uv)
            conditions += f", Vbat12:{text_or_na(data['battery_12v_volts'], '.2f')}V"
        if 'counter' in tail:
            at = tag_offset + tail['counter']
            counter = BinaryTools.not_fill(BinaryTools.le_fit(x, at, 3), 0xffffff)   # 0xFFFFFF: unwritten fill
            data['distance_km'] = none_if_any_none(lambda v: round(v * cls.TELEMETRY_DISTANCE_KM_PER_UNIT, 1), counter)
            conditions += f", Odo:{text_or_na(data['distance_km'], '.1f')}km"
        if 'speed' in tail:
            speed_mm_h = BinaryTools.unpack('int32', x, tag_offset + tail['speed'])
            speed = None if speed_mm_h < 0 else speed_mm_h / cls.TELEMETRY_SPEED_MM_PER_KM
            data['speed_kmh'] = ctl(speed)
            conditions += f", Speed:{fmt(data['speed_kmh'])}km/h"
        if 'range' in tail:
            range_raw = BinaryTools.unpack('uint16', x, tag_offset + tail['range'])
            data['range_km'] = None if range_raw == cls.TELEMETRY_RANGE_NOT_AVAILABLE else range_raw / 100.0
            conditions += f", Range:{fmt(data['range_km'])}km"
        conditions += f", Valid(ctrl/bms):{int(controller_ok)}/{int(bms_ok)}"
        return data, conditions

    # Entry types 0x52 and 0x53: the medium and large tiers of the family
    # whose small tier is 0x51 (vehicle_state_telemetry). Same head layout as
    # 0x51 and as 0x4B-0x4D: the shared 6-byte prefix, then a block that
    # widens by 4 bytes per tier, then a 21-byte segment, then the 4-byte
    # NUL-padded ASCII state tag, so the tag sits at payload offset 35 / 39 /
    # 43 for 0x51 / 0x52 / 0x53. Each tier also comes in a variant 4 bytes
    # longer (0x52: 81 and 85 bytes; 0x53: 95 and 99, plus a rare 93).
    # The tag, framing and the SOC / pack voltage / battery current triple
    # (tag-9 / tag-8 / tag-4) are decoded; every other byte is preserved in
    # raw_hex. Evidence: analysis/fst_part2_unknown_types.md,
    # analysis/gen3_page_claims.md.
    # message_type -> (tier name, accepted payload lengths, state tag offset)
    TELEMETRY_TIERS = {
        0x52: ('medium', (81, 85), 39),
        0x53: ('large', (93, 95, 99), 43),
    }
    # LIMP: seen in 0x51 records of two Gen3 MBB files (analysis/gen3_declined.md);
    # shown as written, no meaning attached.
    TELEMETRY_TAGS = frozenset(
        ['RUN', 'PWSU', 'CHRG', 'WAIT', 'STOP', 'HIB', 'WAKE', 'FWUP', 'STRT', 'REV', 'PARK', 'LIMP'])

    @classmethod
    def vehicle_state_telemetry_tier(cls, message_type, x, firmware=None, timestamp=None):
        """Types 0x52 / 0x53 - state-tagged telemetry, medium / large tier.

        Decodes the tier, the state tag, the shared 6-byte prefix and the
        same SOC / pack voltage / battery current triple 0x51 carries
        (analysis/gen3_page_claims.md, Claim 1 and its 2026-09-30
        addendum): u8 at tag-9, u32 LE mV at tag-8, i32 LE mA at tag-4,
        addressed relative to the tag so every length variant of both
        tiers reads the same way. Every other byte is unidentified and kept
        in raw_hex. Voltage and current are None when the BMS validity flag
        says the BMS is not reporting (telemetry_pack_fields). A payload whose
        length is not one of the accepted variants, or whose tag is not one
        of the known state names, falls back to the raw-hex report
        unhandled_entry_format() already gives these types.
        """
        tier, lengths, tag_offset = cls.TELEMETRY_TIERS[message_type]
        if len(x) not in lengths:
            return cls.unhandled_entry_format(message_type, x)

        tag_bytes = bytes(x[tag_offset:tag_offset + 4])
        state = tag_bytes.rstrip(b'\x00').decode('ascii', errors='replace')
        if state not in cls.TELEMETRY_TAGS or tag_bytes != state.encode('ascii').ljust(4, b'\x00'):
            return cls.unhandled_entry_format(message_type, x)

        prefix = cls.fst_entry_prefix(x)
        if prefix['subsecond_us'] > cls.FST_SUBSECOND_MAX_US:
            return cls.unhandled_entry_format(message_type, x)

        soc, pack_volts, pack_amps, pack_conditions = cls.telemetry_pack_fields(x, tag_offset)

        structured_data = {
            'telemetry_tier': tier,
            'state': state,
        }
        structured_data.update(prefix)
        structured_data['state_of_charge_percent'] = soc
        structured_data['pack_voltage_volts'] = pack_volts
        structured_data['battery_current_amps'] = pack_amps
        extended, extended_conditions = cls.telemetry_extended_fields(message_type, x, tag_offset, firmware, timestamp)
        structured_data.update(extended)
        for rel, name in cls.TELEMETRY_TIER_FLAG_FIELDS.get((message_type, len(x)), {}).items():
            structured_data[name] = BinaryTools.unpack('uint8', x, tag_offset + rel)
        tail = cls.TELEMETRY_TAIL_FIELDS.get((message_type, len(x)), {})
        for key in ('modules', 'contactors', 'fault'):
            if key in tail:
                structured_data[cls.TELEMETRY_TAIL_WIDTHS[key][1]] = BinaryTools.unpack('uint8', x, tag_offset + tail[key])
        if 'num_can_modules' in structured_data:
            extended_conditions += (f", BMS modules/contactors:{structured_data['num_can_modules']}"
                                    f"/{structured_data['num_contactors_closed']}")
        if 'controller_fault_code' in structured_data:
            extended_conditions += f", controller code:{structured_data['controller_fault_code']}"
        if (message_type, len(x)) in cls.TELEMETRY_COLDEST_REPEAT:
            entry_rev = firmware.rev_at(timestamp) if firmware is not None and timestamp is not None else None
            repeat = None
            if isinstance(entry_rev, int) and entry_rev <= cls.TELEMETRY_COLDEST_REPEAT_MAX_REV:
                repeat = BinaryTools.unpack('int8', x, tag_offset + cls.TELEMETRY_COLDEST_REPEAT[(message_type, len(x))])
            structured_data['bms_lowest_dis_allow'] = repeat
        structured_data['raw_hex'] = bytes(x).hex()

        return {
            'event': 'Vehicle State Telemetry',
            'conditions': f'State: {state}, tier: {tier}, {pack_conditions}, {extended_conditions}',
            'structured_data': structured_data
        }

    BATTERY_STATUS_NO_VCAP = 0xffffff9c   # -100 mV
    # The classic MBB firmware writes -100 C for a temperature it has no
    # sensor reading for (invalid thermistor): not a temperature.
    LEGACY_MBB_NO_TEMP_C = -100

    @classmethod
    def legacy_temp(cls, value):
        """A classic MBB temperature, or None for the firmware's -100 C
        no-reading value."""
        return None if value == cls.LEGACY_MBB_NO_TEMP_C else value

    @classmethod
    def legacy_pack_temps(cls, high_raw, low_raw):
        """Classic MBB pack high / low temperatures. When the high reading
        is the -100 C no-reading value, a low of 127 C (the largest signed
        byte, never seen otherwise) is no reading either."""
        high, low = cls.legacy_temp(high_raw), cls.legacy_temp(low_raw)
        if high_raw == cls.LEGACY_MBB_NO_TEMP_C and low_raw == 127:
            low = None
        return high, low

    @classmethod
    def battery_status(cls, x):
        opening_contactor = 'Opening Contactor'
        closing_contactor = 'Closing Contactor'
        registered = 'Registered'
        events = {
            0x00: opening_contactor,
            0x01: closing_contactor,
            0x02: registered,
        }

        # Extract binary data once
        # Written at several lengths (14 bytes, without capacitor voltage,
        # current and serial, on early firmware); a field the record does not
        # hold is None.
        fit = BinaryTools.unpack_fit
        event = fit('uint8', x, 0x0)
        module_num = fit('uint8', x, 0x1)
        mod_volt = none_if_any_none(convert_mv_to_v, fit('uint32', x, 0x2))
        sys_max = none_if_any_none(convert_mv_to_v, fit('uint32', x, 0x6))
        sys_min = none_if_any_none(convert_mv_to_v, fit('uint32', x, 0xa))
        capacitor_raw = fit('uint32', x, 0x0e)
        # -100 mV (0xffffff9c) is the value written when there is no
        # capacitor reading (key-on rows, controller not yet powered): it is
        # the only negative value apart from damaged rows. Not a voltage.
        capacitor_volt = None if capacitor_raw in (None, cls.BATTERY_STATUS_NO_VCAP) else convert_mv_to_v(capacitor_raw)
        battery_current = fit('int16', x, 0x12)
        # Opening and Registered rows often leave whole blocks unwritten
        # (zero), where a real reading cannot be zero: a connected module's
        # voltage, and the system max / min pack voltages. A block left all
        # zero is no reading; a lone zero elsewhere (0 A as the contactor
        # opens) is kept.
        if event in (0x00, 0x02):
            body = bytes(x[2:])
            if event == 0x00 and len(body) and not any(body):
                mod_volt = sys_max = sys_min = capacitor_volt = battery_current = None
            elif len(x) >= 14 and not any(x[2:14]):
                mod_volt = sys_max = sys_min = None
            elif len(x) >= 14 and not any(x[6:14]):
                sys_max = sys_min = None
        serial_no = BinaryTools.unpack_str(x, 0x14, count=len(x[0x14:]))

        # Ensure the serial is printable
        printable_serial_no = ''.join(c for c in serial_no
                                      if c not in string.printable)
        if not printable_serial_no:
            printable_serial_no = hex_of_value(serial_no)
        # Only the Registered event carries the pack serial. In the other
        # events these bytes are a constant of the MBB firmware (3c ff 00,
        # 78 0b 00 or 08 0c 00), not a serial.
        if event != 0x02 or cls.is_unset_serial(printable_serial_no):
            printable_serial_no = None   # (or the firmware's not-set value)

        event_name = events.get(event, 'Unknown' if event is None else 'Unknown (0x{:02x})'.format(event))

        # Build structured data
        structured_data = {
            'module_number': module_num,
            'event_type': event_name,
            'event_code': event,
            'module_voltage_volts': mod_volt,
            'system_max_voltage_volts': sys_max,
            'system_min_voltage_volts': sys_min,
            'voltage_difference_volts': none_if_any_none(lambda a, b: a - b, sys_max, sys_min),
            'capacitor_voltage_volts': capacitor_volt,
            'battery_current_amps': battery_current,
            'serial_number': printable_serial_no,
            'precharge_percent': (convert_ratio_to_percent(capacitor_volt, mod_volt)
                                  if event == 1 and capacitor_volt is not None and mod_volt is not None else None)
        }
        # A damaged record (ROW_DAMAGE_LIMITS): every value is withheld; the
        # event and module bytes name the event and stay.
        if cls.row_values_damaged(volts_mv=(fit('uint32', x, 0x2), fit('uint32', x, 0x6), fit('uint32', x, 0xa)),
                                  capacitor_mv=(None if capacitor_volt is None else capacitor_raw,),
                                  amps=(battery_current,)):
            cls.withhold_damaged_row(structured_data, keep=('module_number', 'event_type', 'event_code'))
        sd = structured_data
        mod_volt, sys_max, sys_min = sd['module_voltage_volts'], sd['system_max_voltage_volts'], sd['system_min_voltage_volts']
        capacitor_volt, battery_current = sd['capacitor_voltage_volts'], sd['battery_current_amps']
        printable_serial_no = sd['serial_number']

        # Generate legacy conditions string for backward compatibility
        if event_name == opening_contactor:
            conditions_msg = 'vmod: {modvolt}V, batt curr: {batcurr}A'.format(
                modvolt=text_or_na(mod_volt, '7.3f'),
                batcurr=text_or_na(battery_current, '3.0f')
            )
        elif event_name == closing_contactor:
            conditions_msg = ('vmod: {modvolt}V, maxsys: {sysmax}V, '
                              'minsys: {sysmin}V, diff: {diff}V, vcap: {vcap}V, '
                              'prechg: {prechg}%').format(
                modvolt=text_or_na(mod_volt, '7.3f'),
                sysmax=text_or_na(sys_max, '7.3f'),
                sysmin=text_or_na(sys_min, '7.3f'),
                vcap=text_or_na(capacitor_volt, '6.3f'),
                diff=text_or_na(structured_data['voltage_difference_volts'], '0.03f'),
                prechg=text_or_na(structured_data['precharge_percent'], '2.0f'))
        elif event_name == registered:
            conditions_msg = 'serial: {serial},  vmod: {modvolt}V'.format(
                serial=printable_serial_no,
                modvolt=text_or_na(mod_volt, '3.3f')
            )
        else:
            conditions_msg = ''

        return {
            'event': 'Module {module} {event}'.format(
                module=text_or_na(module_num, '02'),
                event=event_name
            ),
            'structured_data': structured_data,
            'conditions': conditions_msg
        }

    @classmethod
    def power_state(cls, x):
        sources = {
            0x01: 'Key Switch',
            0x02: 'Ext Charger 0',
            0x03: 'Ext Charger 1',
            0x04: 'Onboard Charger',
        }

        # Extract binary data once
        # The cause byte is None when the record does not hold it. Byte 0
        # names the event (Power On / Off), so it is read as before.
        power_on_cause_code = BinaryTools.unpack_fit('uint8', x, 0x1)
        power_on = BinaryTools.unpack('bool', x, 0x0)
        power_state_text = convert_bit_to_on_off(power_on)
        source_name = sources.get(power_on_cause_code, 'Unknown')

        # Build structured data
        structured_data = {
            'power_on': power_on,
            'power_state': power_state_text,
            'power_source_code': power_on_cause_code,
            'power_source': source_name,
            'is_key_switch': power_on_cause_code == 0x01,
            'is_external_charger': power_on_cause_code in [0x02, 0x03],
            'is_onboard_charger': power_on_cause_code == 0x04,
            'is_known_source': power_on_cause_code in sources
        }

        # Generate legacy conditions string for backward compatibility
        legacy_conditions = source_name

        return {
            'event': 'Power ' + power_state_text,
            'structured_data': structured_data,
            'conditions': legacy_conditions
        }

    @classmethod
    def sevcon_power_state(cls, x):
        # Extract binary data once
        power_on = BinaryTools.unpack('bool', x, 0x0)
        power_state_text = convert_bit_to_on_off(power_on)

        # Build structured data
        structured_data = {
            'sevcon_power_on': power_on,
            'power_state': power_state_text,
            'is_powered': power_on,
            'controller_type': 'sevcon'
        }

        return {
            'event': 'Sevcon Turned ' + power_state_text,
            'structured_data': structured_data,
            'conditions': None  # No legacy conditions needed for this simple event
        }

    @classmethod
    def show_bluetooth_state(cls, x):
        return {
            'event': 'BT RX buffer reset'
        }

    @classmethod
    def battery_discharge_current_limited(cls, x):
        # Extract binary data once
        # Early firmware writes only the 2-byte limit; a field the record
        # does not hold is None, and so is anything derived from it.
        fit = BinaryTools.unpack_fit
        limit = fit('uint16', x, 0x00)
        min_cell_mv = fit('uint16', x, 0x02)
        # MaxPackTemp is a signed byte (the firmware renderer reads it with
        # ldrsb); below freezing it read 255..242 C as uint8.
        # analysis/legacy_mbb_disarmed_current.md.
        temp = cls.legacy_temp(fit('int8', x, 0x04))
        max_amp = fit('uint16', x, 0x05)
        limit_percentage = none_if_any_none(convert_ratio_to_percent, limit, max_amp)

        # Build structured data
        structured_data = {
            'limit_current_amps': limit,
            'max_current_amps': max_amp,
            'limit_percentage': limit_percentage,
            'min_cell_voltage_mv': min_cell_mv,
            'min_cell_voltage_volts': none_if_any_none(lambda v: round(v / 1000.0, 3), min_cell_mv),
            'max_pack_temp_celsius': temp,
            'is_current_limited': True,
            'current_reduction_amps': none_if_any_none(lambda a, b: a - b, max_amp, limit)
        }
        # A damaged record (ROW_DAMAGE_LIMITS): every value is withheld; the
        # current-limited flag is the row type's constant and stays. A
        # maximum current past the bound on its own is the record's last
        # field read past its end (in the data, records whose length byte
        # counts one byte more than they hold, the last byte being the next
        # entry's 0xb2): that field and the two values derived from it are
        # withheld, and the rest stays.
        if cls.row_values_damaged(amps=(limit,), cells_mv=(min_cell_mv,), pack_temps=(temp,)):
            cls.withhold_damaged_row(structured_data, keep=('is_current_limited',))
        elif cls.row_values_damaged(amps=(max_amp,)):
            cls._withhold_payload_fields(structured_data, [k for k in ('max_current_amps', 'limit_percentage',
                                                                       'current_reduction_amps')
                                                           if structured_data[k] is not None])
        sd = structured_data

        # Generate legacy conditions string for backward compatibility
        legacy_conditions = '{limit} A ({percent}%), MinCell: {min_cell}mV, MaxPackTemp: {temp}C'.format(
            limit=text_or_na(sd['limit_current_amps']),
            min_cell=text_or_na(sd['min_cell_voltage_mv']),
            temp=text_or_na(sd['max_pack_temp_celsius']),
            percent=text_or_na(sd['limit_percentage'], '.2f')
        )

        return {
            'event': 'Batt Dischg Cur Limited',
            'structured_data': structured_data,
            'conditions': legacy_conditions
        }

    @classmethod
    def low_chassis_isolation(cls, x):
        # Extract binary data once
        resistance_kohms = BinaryTools.unpack_fit('uint32', x, 0x00)
        cell_number = BinaryTools.unpack_fit('uint8', x, 0x04)

        # Build structured data
        structured_data = {
            'resistance_kohms': resistance_kohms,
            'resistance_ohms': none_if_any_none(lambda v: v * 1000, resistance_kohms),
            'resistance_mohms': none_if_any_none(lambda v: v * 1000000, resistance_kohms),
            'affected_cell_number': cell_number,
            'isolation_fault': True,
            'is_critical': none_if_any_none(lambda v: v < 500, resistance_kohms)  # Typical critical threshold
        }
        # A damaged record (ROW_DAMAGE_LIMITS): every value is withheld; the
        # isolation-fault flag is the row type's constant and stays.
        if cls.row_values_damaged(kohm=(resistance_kohms,), cell_numbers=(cell_number,)):
            cls.withhold_damaged_row(structured_data, keep=('isolation_fault',))
        sd = structured_data

        # Generate legacy conditions string for backward compatibility
        legacy_conditions = '{kohms} KOhms to cell {cell}'.format(
            kohms=text_or_na(sd['resistance_kohms']),
            cell=text_or_na(sd['affected_cell_number'])
        )

        return {
            'event': 'Low Chassis Isolation',
            'structured_data': structured_data,
            'conditions': legacy_conditions
        }

    @classmethod
    def precharge_decay_too_steep(cls, x):
        return {
            'event': 'Precharge Decay Too Steep. Restarting Sevcon.'
        }

    @classmethod
    def disarmed_status(cls, x):
        # Extract raw binary data once into structured format
        # Pack temperatures are signed bytes (the firmware renderer reads
        # them with ldrsb in Riding, Charging and Disarmed alike): below
        # freezing, and the -100 C invalid-thermistor value, read as uint8
        # gave 156..255 C. analysis/legacy_mbb_disarmed_current.md.
        # The record is written at several lengths (one byte at the shortest);
        # a field the record does not hold is None.
        fit = BinaryTools.unpack_fit
        pack_temp_hi, pack_temp_low = cls.legacy_pack_temps(fit('int8', x, 0x0), fit('int8', x, 0x1))
        soc = fit('uint16', x, 0x2)
        pack_voltage = none_if_any_none(convert_mv_to_v, BinaryTools.not_fill(fit('uint32', x, 0x4), 0x7fffffff, 0xffffffff))
        motor_temp = cls.legacy_temp(fit('int16', x, 0x8))
        controller_temp = cls.legacy_temp(fit('int16', x, 0xa))
        rpm = fit('uint16', x, 0xc)
        # Signed 16-bit, the same field as run_status(): the MBB firmware
        # renders Disarmed (0x3c) and Riding (0x2c) with one template and
        # reads offset 0x10 as a sign-extended halfword for both. Read as
        # uint8 it turned every charging current of -1..-128 A into
        # 255..128 A. Evidence: analysis/legacy_mbb_disarmed_current.md.
        battery_current = fit('int16', x, 0x10)
        mods = fit('uint8', x, 0x12)
        motor_current = fit('int8', x, 0x13)
        ambient_temp = cls.legacy_temp(fit('int16', x, 0x15))
        odometer = BinaryTools.not_fill(fit('uint32', x, 0x17), 0xffffffff)
        if cls.status_block_unwritten(x):
            pack_voltage = motor_temp = controller_temp = rpm = battery_current = None
            mods = motor_current = ambient_temp = odometer = None
            if soc == 0:
                soc = None
            if not any(x[0:2]):
                pack_temp_hi = pack_temp_low = None   # the whole record is zero

        # Build structured data dictionary
        structured_data = {
            'pack_temp_high_celsius': pack_temp_hi,
            'pack_temp_low_celsius': pack_temp_low,
            'state_of_charge_percent': soc,
            'pack_voltage_volts': pack_voltage,
            'motor_temp_celsius': motor_temp,
            'controller_temp_celsius': controller_temp,
            'motor_rpm': rpm,
            'battery_current_amps': battery_current,
            'motor_current_amps': motor_current,
            'ambient_temp_celsius': ambient_temp,
            'odometer_km': odometer,
            'modules_status': mods,
            'vehicle_state': 'disarmed'
        }
        # A damaged record (ROW_DAMAGE_LIMITS): every value is withheld; the
        # vehicle-state constant stays.
        if cls.status_row_damaged(structured_data):
            cls.withhold_damaged_row(structured_data, keep=('vehicle_state',))
        else:
            cls.status_partly_unwritten(structured_data, fit('int8', x, 0x0), fit('int8', x, 0x1))
        sd = structured_data

        # Generate legacy conditions string for backward compatibility
        legacy_conditions = (
            'PackTemp: h {pack_temp_hi}C, l {pack_temp_low}C, '
            'PackSOC:{soc}%, '
            'Vpack:{pack_voltage}V, '
            'MotAmps:{motor_current}, BattAmps:{battery_current}, '
            'Mods: {mods}, '
            'MotTemp:{motor_temp}C, CtrlTemp:{controller_temp}C, '
            'AmbTemp:{ambient_temp}C, '
            'MotRPM:{rpm}, '
            'Odo:{odometer}km').format(
                pack_temp_hi=text_or_na(sd['pack_temp_high_celsius']),
                pack_temp_low=text_or_na(sd['pack_temp_low_celsius']),
                soc=text_or_na(sd['state_of_charge_percent'], '3d'),
                pack_voltage=text_or_na(sd['pack_voltage_volts'], '03.3f'),
                motor_temp=text_or_na(sd['motor_temp_celsius'], '4d'),
                controller_temp=text_or_na(sd['controller_temp_celsius'], '4d'),
                rpm=text_or_na(sd['motor_rpm'], '4d'),
                battery_current=text_or_na(sd['battery_current_amps'], '4d'),
                mods=text_or_na(sd['modules_status'], '02b'),
                motor_current=text_or_na(sd['motor_current_amps'], '4d'),
                ambient_temp=text_or_na(sd['ambient_temp_celsius'], '4d'),
                odometer=text_or_na(sd['odometer_km'], '5d'))

        return {
            'event': 'Disarmed',
            'structured_data': structured_data,  # NEW: Direct structured data
            'conditions': legacy_conditions  # LEGACY: For backward compatibility
        }

    # Classic (REV0/REV1) MBB entry types named by the MBB firmware's own
    # event-log renderer: the "dumpall" console decoder in the MY17 MBB image
    # 75-08036-40 (switch on entry type, default "ERROR: No such event: %d").
    # Field offsets, sizes, signedness and order below are the renderer's own
    # reads, taken from the disassembly; payload lengths are the log writer's
    # own immediate lengths. Every layout was re-checked against the full
    # classic MBB population through the real entry walker. Evidence:
    # analysis/mbb_firmware_strings.md. Any length the firmware does not
    # write falls back to unhandled_entry_format(), exactly as before.

    @classmethod
    def battery_contactor_closed(cls, x):
        # Extract binary data once
        module_number = BinaryTools.unpack('uint8', x, 0x0)

        # Build structured data
        structured_data = {
            'module_number': module_number,
            'contactor_state': 'closed',
            'contactor_closed': True,
            'event_type': 'contactor_closure',
            'module_id': f'module_{module_number:02d}'
        }

        return {
            'event': 'Battery module {module:02} contactor closed'.format(module=module_number),
            'structured_data': structured_data,
            'conditions': None  # No legacy conditions needed for this simple event
        }

    @classmethod
    def contactor_closed_or_precharge_failed(cls, x):
        """Type 0x3d carries two different events depending on firmware era,
        told apart by payload length:
        - 1 byte: "Battery module N contactor closed" (module number), the
          original upstream reading. Found in early (2013 model year) MBB
          logs, values 0/1, typically right after a "Module N FETs are now
          Closed" / "Contactor took N ms to close" debug string. Decoded
          by battery_contactor_closed(), unchanged.
        - 4 bytes: "Sevcon Failed To Fully Precharge", see
          sevcon_precharge_failed().
        Any other length falls back to unhandled_entry_format()."""
        if len(x) == 1:
            return cls.battery_contactor_closed(x)
        return cls.sevcon_precharge_failed(x)

    @classmethod
    def sevcon_precharge_failed(cls, x):
        """Type 0x3d: "Sevcon Failed To Fully Precharge (%d mV). Restarting
        Sevcon.", 4 bytes, one uint32 in mV.

        The value is the controller capacitor voltage actually reached when
        the attempt was abandoned, not a shortfall: the writer logs the same
        firmware global that the 0x33 module-status writer stores at its
        offset 0x0e (decoded there as capacitor_voltage_volts, "vcap"), and
        the failure test is 100 * that value / target < 98 percent.
        Before this, every 0x3d entry was read as the 1-byte module-number
        event, which gave 4-byte entries nonsense like "Battery module 233
        contactor closed".
        """
        if len(x) != 4:
            return cls.unhandled_entry_format(0x3d, x)
        capacitor_mv = BinaryTools.unpack('uint32', x, 0x00)
        structured_data = {'capacitor_voltage_volts': convert_mv_to_v(capacitor_mv)}
        # A capacitor voltage over 200 V is a damaged record (real rows stay
        # within 124 V): the value is withheld.
        if cls.row_values_damaged(capacitor_mv=[capacitor_mv]):
            cls.withhold_damaged_row(structured_data)
        capacitor_volt = structured_data['capacitor_voltage_volts']
        return {
            'event': 'Sevcon Failed To Fully Precharge',
            'structured_data': structured_data,
            'conditions': 'vcap: {vcap}V. Restarting Sevcon.'.format(vcap=text_or_na(capacitor_volt, '.3f')),
            # Explicit override: determine_log_level() would otherwise read
            # 'FAILED' in the event name and call this ERROR, a side effect
            # of the renaming rather than a deliberate severity choice. Its
            # sibling event, "Precharge Decay Too Steep. Restarting
            # Sevcon.", renders INFO; WARNING is the closest real level to
            # that for an abnormal-but-recovered condition.
            'log_level': 'WARNING',
        }

    @classmethod
    def high_throttle_disable(cls, x):
        """Type 0x02: "High Throttle Disable.     thr   = %u mV", 2 bytes: one
        uint16 LE, the throttle voltage in mV (the classic MBB firmware's own
        renderer reads it with its u16 helper at offset 0). Logged at key-on,
        next to the contactor closing, when the throttle reads above its
        closed position; the drive is held off until it is released."""
        if len(x) != 2:
            return cls.unhandled_entry_format(0x02, x)
        thr_volt = convert_mv_to_v(BinaryTools.unpack('uint16', x, 0x00))
        return {
            'event': 'High Throttle Disable',
            'structured_data': {
                'thr_voltage_volts': thr_volt,
            },
            'conditions': 'thr: {t:.3f}V'.format(t=thr_volt),
        }

    @classmethod
    def bms_text_record(cls, x):
        """Type 0x02 in a BMS log: a text line, the message itself as
        printable ASCII (no level word, no terminator; a trailing NUL, CR or
        LF is dropped), e.g. "Pack Thermistor 4 is invalid -100C" or "EEPROM
        Test Failed": the battery's self-test and cell checks. The event is
        the message, and its level comes from the same rules as other text
        lines. A payload that is not such text (erased 0xFF, empty, or bytes
        of another entry) stays undecoded, as Unknown Type 2: the MBB's 0x02
        name does not apply in a BMS log."""
        text = bytes(x).rstrip(b'\x00\r\n')
        if text and all(0x20 <= c < 0x7f for c in text):
            return cls._debug_text_entry(text.decode('ascii'))
        entry = cls.unhandled_entry_format(0x02, x)
        entry['event'] = 'Unknown Type 2'
        return entry

    @classmethod
    def mbb_bms_isolation_fault(cls, x):
        """Type 0x31: "BMS Isolation Fault        BMS: %d", 1 byte: uint8, the
        number of the battery module (BMS) that reported the fault (the
        classic MBB firmware's renderer reads byte 0)."""
        if len(x) != 1:
            return cls.unhandled_entry_format(0x31, x)
        module_number = BinaryTools.unpack('uint8', x, 0x00)
        return {
            'event': 'MBB BMS Isolation Fault',
            'structured_data': {
                'module_number': module_number,
            },
            'conditions': 'BMS: {m}'.format(m=module_number),
        }

    # Type 0x3e: ten (C, B) pairs, capacitor and battery voltage during
    # precharge. A pair the firmware did not fill holds -100 in both values
    # (the first pairs of a short sequence).
    PRECHARGE_PAIRS = 10
    PRECHARGE_PAIR_UNSET = -100

    @classmethod
    def precharge_voltage_pairs(cls, x):
        """Type 0x3e: ten pairs of int32 LE values in mV, printed by the
        classic MBB firmware's renderer as "C:%6d B:%6d" (C at offset 8n, B
        at 8n+4), 80 bytes, logged as the contactor closes: the precharge
        curve. C is the controller capacitor (bus) voltage and B the battery
        voltage during precharge; C climbs from well below the pack to meet B
        across the ten samples. The keys keep the firmware's letters, C and
        B. A pair holding -100 in both values was not filled and is None."""
        if len(x) != 8 * cls.PRECHARGE_PAIRS:
            return cls.unhandled_entry_format(0x3e, x)
        structured_data = {}
        parts = []
        for n in range(cls.PRECHARGE_PAIRS):
            c = BinaryTools.unpack('int32', x, 8 * n)
            b = BinaryTools.unpack('int32', x, 8 * n + 4)
            if c == cls.PRECHARGE_PAIR_UNSET and b == cls.PRECHARGE_PAIR_UNSET:
                c_volt = b_volt = None
            else:
                c_volt, b_volt = convert_mv_to_v(c), convert_mv_to_v(b)
            structured_data['c_voltage_{}_volts'.format(n + 1)] = c_volt
            structured_data['b_voltage_{}_volts'.format(n + 1)] = b_volt
            parts.append('C{n}: {c} B{n}: {b}'.format(
                n=n + 1, c=text_or_na(c_volt, '.3f'), b=text_or_na(b_volt, '.3f')))
        return {
            'event': 'Precharge Voltages',
            'structured_data': structured_data,
            'conditions': ', '.join(parts),
        }

    @classmethod
    def bms_disable_low_bat(cls, x):
        """Type 0x1c: "BMS Disable - Low Bat", 8 bytes: uint32 pack sum mV,
        uint8 capacity %, uint8 module, uint16 status."""
        if len(x) != 8:
            return cls.unhandled_entry_format(0x1c, x)
        pack_sum_volt = convert_mv_to_v(BinaryTools.unpack('uint32', x, 0x00))
        capacity = BinaryTools.unpack('uint8', x, 0x04)
        module_number = BinaryTools.unpack('uint8', x, 0x05)
        status = BinaryTools.unpack('uint16', x, 0x06)
        return {
            'event': 'BMS Disable - Low Bat',
            'structured_data': {
                'pack_sum_voltage_volts': pack_sum_volt,
                'capacity_percent': capacity,
                'module_number': module_number,
                'status_flags': status,
                'status_hex': f'0x{status:04x}',
            },
            'conditions': 'pack sum: {v:.3f}V, capacity: {c}%, module: {m}, status: 0x{s:04X}'.format(
                v=pack_sum_volt, c=capacity, m=module_number, s=status)
        }

    @classmethod
    def bms_disable_temp(cls, message_type, x):
        """Types 0x1e / 0x1f: "BMS Disable - High Temp" / "BMS Disable - Low
        Temp", 4 bytes: int8 pack temp C, uint8 module, uint16 status. The
        firmware logs -100 C for an invalid thermistor reading: None."""
        if len(x) != 4:
            return cls.unhandled_entry_format(message_type, x)
        pack_temp = cls.legacy_temp(BinaryTools.unpack('int8', x, 0x00))
        module_number = BinaryTools.unpack('uint8', x, 0x01)
        status = BinaryTools.unpack('uint16', x, 0x02)
        return {
            'event': 'BMS Disable - High Temp' if message_type == 0x1e else 'BMS Disable - Low Temp',
            'structured_data': {
                'pack_temp_celsius': pack_temp,
                'module_number': module_number,
                'status_flags': status,
                'status_hex': f'0x{status:04x}',
            },
            'conditions': 'Pack Temp: {t} C, Module: {m}, Status: 0x{s:04X}'.format(
                t=text_or_na(pack_temp), m=module_number, s=status)
        }

    @classmethod
    def batt_temp_status(cls, x):
        """Type 0x20: battery temperature state, 3 bytes: uint8 state (0
        "Batt Temp Okay", 1-2 "Batt High Temp Stage N", 3 "Batt Low Temp"),
        int8 pack temp C, uint8 module. A state byte above 3 has no name in
        the firmware and falls back to the raw report."""
        if len(x) != 3:
            return cls.unhandled_entry_format(0x20, x)
        state_code = BinaryTools.unpack('uint8', x, 0x00)
        if state_code > 3:
            return cls.unhandled_entry_format(0x20, x)
        pack_temp = cls.legacy_temp(BinaryTools.unpack('int8', x, 0x01))
        module_number = BinaryTools.unpack('uint8', x, 0x02)
        if state_code == 0:
            event, state = 'Batt Temp Okay', 'okay'
        elif state_code == 3:
            event, state = 'Batt Low Temp', 'low'
        else:
            event, state = 'Batt High Temp Stage {n}'.format(n=state_code), 'high'
        structured_data = {'state': state}
        if state == 'high':
            structured_data['stage'] = state_code
        structured_data['pack_temp_celsius'] = pack_temp
        structured_data['module_number'] = module_number
        return {
            'event': event,
            'structured_data': structured_data,
            'conditions': 'Pack Temp: {t} C, Module: {m}'.format(t=text_or_na(pack_temp), m=module_number)
        }

    @classmethod
    def high_motor_controller_temp(cls, x):
        """Type 0x26: "High Mot/Ctrl", 6 bytes: uint16 motor temp C, uint16
        controller temp C. The firmware renderer never reads bytes 4-5, so
        they are not identified and stay in raw_hex with the rest of the
        payload."""
        if len(x) != cls.HIGH_MOTOR_CONTROLLER_TEMP_LENGTH:
            return cls.unhandled_entry_format(0x26, x)
        motor_temp = BinaryTools.unpack('uint16', x, 0x00)
        controller_temp = BinaryTools.unpack('uint16', x, 0x02)
        return {
            'event': 'High Mot/Ctrl',
            'structured_data': {
                'motor_temp_celsius': motor_temp,
                'controller_temp_celsius': controller_temp,
                'raw_hex': bytes(x).hex(),
            },
            'conditions': 'Mot: {m}C, Ctrl: {c}C'.format(m=motor_temp, c=controller_temp)
        }

    @classmethod
    def exceeded_max_charge_amps(cls, x):
        """Type 0x35: "Exceeded Max Charge Amps", two forms, both handled by
        the firmware renderer's own length branch:
        - 5 bytes: uint8 module, int8 amps exceeded, uint8 seconds exceeded,
          int16 amps at log
        - 6 bytes: uint8 module, int16 amps exceeded, uint8 seconds
          exceeded, int16 amps at log
        Charging current is negative in this log's sign convention."""
        if len(x) == 5:
            exceeded = BinaryTools.unpack('int8', x, 0x01)
            seconds = BinaryTools.unpack('uint8', x, 0x02)
            at_log = BinaryTools.unpack('int16', x, 0x03)
        elif len(x) == 6:
            exceeded = BinaryTools.unpack('int16', x, 0x01)
            seconds = BinaryTools.unpack('uint8', x, 0x03)
            at_log = BinaryTools.unpack('int16', x, 0x04)
        else:
            return cls.unhandled_entry_format(0x35, x)
        module_number = BinaryTools.unpack('uint8', x, 0x00)
        return {
            'event': 'Exceeded Max Charge Amps',
            'structured_data': {
                'module_number': module_number,
                'exceeded_current_amps': exceeded,
                'exceeded_seconds': seconds,
                'current_at_log_amps': at_log,
            },
            'conditions': 'modnum: {m}, amps_exceeded: {e}, sec_exceeded: {s}, amps_at_log: {a}'.format(
                m=module_number, e=exceeded, s=seconds, a=at_log)
        }

    @classmethod
    def vehicle_state_telemetry(cls, x, firmware=None, timestamp=None):
        """Parse Type 81 (0x51) - Vehicle State Telemetry (64 or 68 bytes).

        This function used to read odometer_meters/odometer_km from bytes
        0-3 and soc_raw/soc_percent from bytes 4-7. Both are wrong: bytes
        0-3 are the entry's own sub-second timestamp fraction and bytes 4-5
        are the same sequence/marker prefix every FST entry type shares
        (Gen2.fst_entry_prefix); bytes 6-7 are always zero. No odometer or
        state-of-charge value was found anywhere else in this payload
        either (see analysis/vst_field_fix.md, which also checked bytes
        10-11, previously read as part of a bogus "ambient_temperature_raw"
        u32 at offset 8: byte 8-9 are always zero, byte 11 is always zero,
        and byte 10 is a 7-value enum that correlates with vehicle_state
        and varies within a single VIN's own files, ruling it out as a
        per-vehicle hardware ID as well as a temperature reading).
        Confirmed: this entry type does not carry odometer or SOC data
        at bytes 0-7. Removed rather than repointed; kept in raw_hex like
        every other unidentified byte in this payload.

        Later finding (analysis/gen3_page_claims.md, Claim 1): a real SOC,
        pack voltage and battery current do sit elsewhere, at payload 26
        (u8), 27 (u32 LE, mV) and 31 (i32 LE, mA), immediately before the
        state tag at 35. Confirmed at corpus scale: voltage 79.9-117.6 V,
        SOC/voltage correlation 0.98 per VIN, charging current negative.
        In HIB the voltage and current fields are almost always zero
        (98.3% / 98.4%). They are None, not zero, when the BMS validity flag
        at tag-25 says the BMS is not reporting (telemetry_pack_fields);
        until that flag was found they were exposed as a raw 0.0.

        The four temperatures at bytes 48/52/56/60 (tag+13..+25) are read
        once, as signed 32-bit values with flag handling, by
        telemetry_extended_fields (motor_temp_c, inverter_temp_c,
        pack_temperature_warmest_c, pack_temperature_coldest_c). They are not
        repeated as unsigned bytes: read that way, -1 shows as 255, negative
        readings as 2xx, and failed sensors as real readings.

        Byte 5 (marker) is exposed raw and unlabeled, same as every other
        FST entry type - not confirmed to mean anything, including the
        "UTC offset" idea floated for it, which remains open.

        Real payloads are 64 or 68 bytes (roughly even split); anything
        else, including the 4-68 byte stray lengths seen in ~0.03% of raw
        entries, falls back to the existing raw-hex report - consistent
        with the length gates in state_snapshot/vehicle_state_telemetry_tier,
        and with how little those stray lengths agree with any real shape.
        """
        if len(x) not in cls.VEHICLE_STATE_TELEMETRY_LENGTHS:
            return cls.unhandled_entry_format(0x51, x)

        tag_bytes = bytes(x[35:39])
        state = tag_bytes.rstrip(b'\x00').decode('ascii', errors='replace')
        if state not in cls.TELEMETRY_TAGS or tag_bytes != state.encode('ascii').ljust(4, b'\x00'):
            return cls.unhandled_entry_format(0x51, x)

        prefix = cls.fst_entry_prefix(x)
        if prefix['subsecond_us'] > cls.FST_SUBSECOND_MAX_US:
            return cls.unhandled_entry_format(0x51, x)

        soc, pack_volts, pack_amps, pack_conditions = cls.telemetry_pack_fields(x, 35)

        structured_data = {'vehicle_state': state}
        structured_data.update(prefix)
        structured_data['state_of_charge_percent'] = soc
        structured_data['pack_voltage_volts'] = pack_volts
        structured_data['battery_current_amps'] = pack_amps
        extended, extended_conditions = cls.telemetry_extended_fields(0x51, x, 35, firmware, timestamp)
        structured_data.update(extended)
        structured_data['raw_hex'] = bytes(x).hex()

        conditions = (
            f"State: {state}, "
            f"{pack_conditions}, "
            f"{extended_conditions}"
        )

        # Determine event name based on state - riding states show as "Riding" for plotting compatibility
        if state in ['RUN']:  # Active states that should show as "Riding"
            event_name = 'Riding'
        else:
            event_name = f'Vehicle State ({state})'

        return {
            'event': event_name,
            'structured_data': structured_data,  # NEW: Direct structured data
            'conditions': conditions  # Human-readable conditions with units
        }

    @classmethod
    def sensor_data(cls, x):
        """Parse Type 84 (0x54) - Sensor Data (22 bytes)

        Optimized Gen2 parser - generates structured data directly from binary.
        Returns structured sensor telemetry with both human-readable conditions and structured JSON data.
        """
        if len(x) < 22:
            return cls.unhandled_entry_format(0x54, x)

        # Extract binary data using BinaryTools.unpack()
        odometer_m = BinaryTools.unpack('uint32', x, 0)      # Distance in meters
        sensor1 = BinaryTools.unpack('uint32', x, 4)         # Sensor value 1
        sensor2 = BinaryTools.unpack('uint32', x, 8)         # Sensor value 2
        sensor3 = BinaryTools.unpack('uint32', x, 12)        # Sensor value 3
        sensor4 = BinaryTools.unpack('uint32', x, 16)        # Sensor value 4
        status = BinaryTools.unpack('uint16', x, 20)         # Status flags

        # Convert derived values
        odometer_km = odometer_m // 1000  # Convert meters to kilometers

        # Create structured data
        structured_data = {
            'odometer_meters': odometer_m,
            'odometer_km': odometer_km,
            'sensor_1_value': sensor1,
            'sensor_2_value': sensor2,
            'sensor_3_value': sensor3,
            'sensor_4_value': sensor4,
            'status_flags': status,
            'status_hex': f'0x{status:04x}'
        }

        # Generate human-readable conditions with units
        conditions = (
            f"Odometer: {odometer_km}km, "
            f"Sensor1: {sensor1}, Sensor2: {sensor2}, "
            f"Sensor3: {sensor3}, Sensor4: {sensor4}, "
            f"Status: 0x{status:04x}"
        )

        return {
            'event': 'Sensor Data',
            'structured_data': structured_data,  # NEW: Direct structured data
            'conditions': conditions  # Human-readable conditions with units
        }

    # Entry type 0x54 in FST/Gen3 MBB files: torque info, 22 bytes. Layout
    # from John Myers' (atomicdog) Gen3 log format datasheet; payload offset
    # = datasheet offset + 6 (the shared prefix, see fst_entry_prefix). All
    # four values are little-endian s32:
    #    6  torque, micro-Nm
    #   10  torque demand, percent x 10, -1000..1000, negative = regen
    #   14  the datasheet's filtered_motor_power_w. Not an instantaneous
    #       power: it is about 1% of pack V x I, climbs steadily through a
    #       ride and restarts near 0 on entering RUN, so it is exposed raw
    #       with no unit
    #   18  discharge power limit, W; -1 when the BMS is not active
    # Checked against the 0x51-0x53 telemetry entry of the same second:
    # torque x omega / (pack V x pack I) has a median near 0.97 in RUN at
    # rpm > 500 with pack V x I above 3 kW (motor efficiency, confirming the
    # micro-Nm scale), torque is positive while driving and negative in
    # regen, and the power limit is -1 in HIB and PWSU.
    TORQUE_INFO_LENGTH = 22
    TORQUE_INFO_POWER_LIMIT_INACTIVE = -1

    @classmethod
    def torque_info(cls, x):
        """Type 0x54 - Torque Info (FST/Gen3 MBB, 22 bytes): see the
        layout comment above. A payload that is not exactly 22 bytes, or
        whose sub-second value is above FST_SUBSECOND_MAX_US, falls back to
        the raw-hex report unhandled_entry_format() gives this type."""
        if len(x) != cls.TORQUE_INFO_LENGTH:
            return cls.unhandled_entry_format(0x54, x)
        prefix = cls.fst_entry_prefix(x)
        if prefix['subsecond_us'] > cls.FST_SUBSECOND_MAX_US:
            return cls.unhandled_entry_format(0x54, x)

        torque_unm = BinaryTools.unpack('int32', x, 6)
        demand_x10 = BinaryTools.unpack('int32', x, 10)
        filtered_power_raw = BinaryTools.unpack('int32', x, 14)
        power_limit = BinaryTools.unpack('int32', x, 18)
        limit_active = power_limit != cls.TORQUE_INFO_POWER_LIMIT_INACTIVE

        structured_data = dict(prefix)
        structured_data['torque_nm'] = torque_unm / 1e6
        structured_data['torque_demand_percent'] = demand_x10 / 10
        structured_data['filtered_motor_power_raw'] = filtered_power_raw
        structured_data['discharge_power_limit_watts'] = power_limit if limit_active else None
        structured_data['bms_power_limit_active'] = limit_active

        limit_text = f"{power_limit} W" if limit_active else "BMS not active"
        return {
            'event': 'Torque Info',
            'conditions': (f"Torque: {structured_data['torque_nm']} Nm, "
                           f"Demand: {structured_data['torque_demand_percent']}%, "
                           f"Filtered motor power (raw): {filtered_power_raw}, "
                           f"Discharge power limit: {limit_text}"),
            'structured_data': structured_data
        }

    @classmethod
    def type_from_block(cls, unescaped_block):
        return BinaryTools.unpack('uint8', unescaped_block, 0x00)

    @classmethod
    def get_message_type_description(cls, message_type):
        """Get descriptive name for log entry message types based on log_structure.md"""
        descriptions = {
            0x00: "Board Status",
            0x01: "Board Status",
            0x02: "High Throttle Disable",
            0x03: "BMS Discharge Level",
            0x04: "BMS Charge Full",
            0x05: "BMS Unknown Type 5",
            0x06: "BMS Discharge Low",
            0x08: "BMS System State",
            0x09: "Key State",
            0x0b: "BMS SOC Adjusted for Voltage",
            0x0d: "BMS Current Sensor Zeroed",
            0x0e: "BMS Unknown Type 14",
            0x0f: "BMS Long Term Storage Stats",
            0x10: "BMS Hibernate State",
            0x11: "BMS Chassis Isolation Fault",
            0x12: "BMS Reflash",
            0x13: "BMS CAN Node ID Changed",
            0x15: "BMS Contactor State",
            0x16: "BMS Discharge Cutback",
            0x18: "BMS Contactor Drive",
            0x1c: "BMS Disable - Low Bat",
            0x1e: "BMS Disable - High Temp",
            0x1f: "BMS Disable - Low Temp",
            0x20: "Batt Temp",
            0x26: "High Mot/Ctrl",
            0x28: "Battery CAN Link Up",
            0x29: "Battery CAN Link Down",
            0x2a: "Sevcon CAN Link Up",
            0x2b: "Sevcon CAN Link Down",
            0x2c: "Riding Status",
            0x2d: "Charging Status",
            0x2f: "Sevcon Status",
            0x30: "Charger Status",
            0x31: "MBB BMS Isolation Fault",
            0x32: "Firmware Build Info",
            0x33: "Battery Module Status",
            0x34: "Power State",
            0x35: "Exceeded Max Charge Amps",
            0x36: "Sevcon Power State",
            0x37: "MBB BT RX Buffer Overflow",
            0x38: "Bluetooth State",
            0x39: "Battery Discharge Current Limited",
            0x3a: "Low Chassis Isolation",
            0x3b: "Precharge Decay Too Steep",
            0x3c: "Disarmed Status",
            0x3d: "Sevcon Failed To Fully Precharge",
            0x3e: "Precharge Voltages",
            0x51: "Vehicle State Telemetry",  # Type 81 (0x51)
            0x52: "Unknown Type 82",          # Type 82 (0x52) - appears in new format
            0x54: "Sensor Data",              # Type 84 (0x54)
            0xfb: "System Information",       # Type 251 (0xfb)
            0xfd: "Debug String"
        }
        return descriptions.get(message_type, f"Unknown Type {message_type}")

    @classmethod
    def unhandled_entry_format(cls, message_type, x):
        description = cls.get_message_type_description(message_type)

        # For completely unknown/unhandled types, show raw data
        if not x or len(x) == 0:
            return {
                'event': description,
                'conditions': 'No additional data'
            }

        # Try to provide meaningful interpretation for common patterns
        conditions = f'Raw data: {display_bytes_hex(x)}'

        # Check for specific patterns that might be meaningful
        if len(x) == 1:
            byte_val = BinaryTools.unpack('uint8', x, 0x00)
            conditions += f' (decimal: {byte_val})'
        elif len(x) == 2:
            word_val = BinaryTools.unpack('uint16', x, 0x00)
            conditions += f' (decimal: {word_val}, 0x{word_val:04X})'
            # Check for specific known values
            if word_val == 0x550A:
                conditions += ' [Possible reference: 0x550A]'
            elif word_val == 0x553A:
                conditions += ' [Possible reference: 0x553A]'
        elif len(x) == 4:
            dword_val = BinaryTools.unpack('uint32', x, 0x00)
            conditions += f' (decimal: {dword_val}, 0x{dword_val:08X})'

        # Try to detect if it might be ASCII text
        try:
            ascii_text = x.decode('ascii').rstrip('\x00')
            if ascii_text.isprintable() and len(ascii_text) > 1:
                conditions += f' [ASCII: "{ascii_text}"]'
        except:
            pass

        return {
            'event': description,
            'conditions': conditions
        }

    @classmethod
    def _entry_parsers(cls, log_type=None, gen3_text=False):
        """The message_type -> decoder dict parse_entry() dispatches through.
        Factored out (pure extraction, no behavior change) so
        collect_paged_bms_entries() can reuse the exact same dispatch table
        rather than duplicating it.

        One shared table across MBB and BMS files, with a narrow,
        explicit override for the two type ids the classic MBB and BMS
        firmwares both use for unrelated events (see
        analysis/mbb_dispatch_fix.md): 0x10/0x11 decode as BMS Hibernate /
        Chassis Isolation Fault by default (log_type omitted, 'BMS', or
        'Unknown Type' - the existing, unchanged behavior for anything not
        confirmed MBB), and as the MBB firmware's own BMS Throt En/Re-
        enable Wire events only when log_type is definitely 'MBB'
        (LogFile.log_type_mbb). Every other type id is unaffected by
        log_type."""
        parsers = {
            # Unknown entry types to be added when defined: type, length, source, example
            0x01: cls.board_status,
            # 0x02, 0x31, 0x3e: classic MBB types, added below for files that are not BMS
            0x03: cls.bms_discharge_level,
            0x04: cls.bms_charge_full,
            0x05: BinaryTools.bms_unknown_type_5,
            0x06: cls.bms_discharge_low,
            0x08: cls.bms_system_state,
            0x09: cls.key_state,
            0x0b: cls.bms_soc_adj_voltage,
            0x0d: cls.bms_curr_sens_zero,
            0x0e: BinaryTools.bms_unknown_type_14,
            0x0f: cls.bms_storage_stats,
            0x10: cls.bms_state,
            0x11: cls.bms_isolation_fault,
            0x12: cls.bms_reflash,
            0x13: cls.bms_change_can_id,
            0x15: cls.bms_contactor_state,
            0x16: cls.bms_discharge_cut,
            0x18: cls.bms_contactor_drive,
            0x1c: cls.bms_disable_low_bat,
            0x1e: lambda m: cls.bms_disable_temp(0x1e, m),
            0x1f: lambda m: cls.bms_disable_temp(0x1f, m),
            0x20: cls.batt_temp_status,
            0x26: cls.high_motor_controller_temp,
            0x28: cls.battery_can_link_up,
            0x29: cls.battery_can_link_down,
            0x2a: cls.sevcon_can_link_up,
            0x2b: cls.sevcon_can_link_down,
            0x2c: cls.run_status,
            0x2d: cls.charging_status,
            0x2f: cls.sevcon_status,
            0x30: cls.charger_status,
            0x32: cls.firmware_build_info,
            0x33: cls.battery_status,
            0x34: cls.power_state,
            0x35: cls.exceeded_max_charge_amps,
            0x36: cls.sevcon_power_state,
            0x37: BinaryTools.mbb_bt_rx_buffer_overflow,
            # 0x37: unknown, 0, 3558_MBB_2016-12-25, 0x37  ???
            0x38: cls.show_bluetooth_state,
            0x39: cls.battery_discharge_current_limited,
            0x3a: cls.low_chassis_isolation,
            0x3b: cls.precharge_decay_too_steep,
            0x3c: cls.disarmed_status,
            0x3d: cls.contactor_closed_or_precharge_failed,
            0x48: cls.charger_info,             # Type 72
            0x49: cls.charging_state,           # Type 73
            0x4b: lambda m: cls.state_snapshot_dispatch(0x4b, m),  # Type 75
            0x4c: lambda m: cls.state_snapshot_dispatch(0x4c, m),  # Type 76
            0x4d: lambda m: cls.state_snapshot_dispatch(0x4d, m),  # Type 77
            0x4e: cls.gen3_firmware_build_info,  # Type 78
            0x4f: cls.queue_full,               # Type 79
            0x51: cls.vehicle_state_telemetry,  # Type 81
            0x52: lambda m: cls.vehicle_state_telemetry_tier(0x52, m),  # Type 82
            0x53: lambda m: cls.vehicle_state_telemetry_tier(0x53, m),  # Type 83
            0x54: cls.sensor_data,              # Type 84
            0xfb: cls.mbb_system_information,   # Type 251
            0xfd: cls.debug_message
        }
        if gen3_text:
            # FST path only (log_version REV3): the payload of a 0xFD entry
            # starts with the shared 6-byte prefix, so the message is not at
            # byte 0. Legacy files keep debug_message() untouched.
            parsers[0xfd] = lambda m: cls.gen3_debug_message(m, log_type)
        if log_type != LogFile.log_type_bms:
            # Classic MBB types: in BMS files 0x31 and 0x3e are only
            # misframed bytes, so they stay unregistered there, and 0x02 is
            # the BMS text record (below).
            # Unknown Type is included because most 0x3e entries are in
            # classic MBB files whose header does not say MBB.
            parsers[0x02] = cls.high_throttle_disable
            parsers[0x31] = cls.mbb_bms_isolation_fault
            parsers[0x3e] = cls.precharge_voltage_pairs
        if log_type == LogFile.log_type_bms:
            parsers[0x02] = cls.bms_text_record
        if log_type == LogFile.log_type_mbb:
            parsers[0x10] = cls.mbb_throttle_enable_wire_disable
            parsers[0x11] = cls.mbb_throttle_enable_wire_reenable
        if gen3_text and log_type == LogFile.log_type_bms:
            # FST/Gen3 BMS cell voltage fault set entries (BMS only; no other
            # file type registers these ids)
            for message_type in cls.BMS_CELL_VOLTAGE_FAULT_EVENTS:
                parsers[message_type] = lambda m, t=message_type: cls.bms_cell_voltage_fault(t, m)
            # 0x4E in a BMS log is the BMS soc_snapshot, not the MBB's
            # firmware_updated
            parsers[0x4e] = cls.bms_soc_snapshot
            # Discharge overcurrent set and clear entries (in MBB logs these
            # ids are other records)
            for message_type in cls.BMS_OVERCURRENT_EVENTS:
                parsers[message_type] = lambda m, t=message_type: cls.bms_overcurrent_fault(t, m)
            # Power supply fault set and clear entries
            for message_type in cls.BMS_POWER_SUPPLY_EVENTS:
                parsers[message_type] = lambda m, t=message_type: cls.bms_power_supply_fault(t, m)
        if gen3_text and log_type != LogFile.log_type_bms:
            # FST/Gen3 MBB: 0x54 is torque info. Unknown Type is included
            # because some FST/Gen3 MBB headers carry an escape byte before
            # the "MBB" device name, which moves it off the offset
            # LogFile.get_log_type() checks. No FST/Gen3 BMS file has been
            # seen with a 0x54 entry. Every other file keeps sensor_data().
            parsers[0x54] = cls.torque_info
        return parsers

    # The FST/Gen3 BMS page format (131,328-byte files; see
    # analysis/pattern_00f0ff00_entries_and_ecuid_outliers.md): every
    # 128-byte page after the first starts with this literal 4-byte marker,
    # overwriting whatever entry bytes were there. PAGE_SIZE is that stride.
    PAGE_MARKER = b'\x00\xf0\xff\x00'
    PAGE_SIZE = 128

    @classmethod
    def is_paged_bms_format(cls, buf):
        """True if buf is the FST/Gen3 BMS page format: the marker present
        at the start of the second and third 128-byte pages. Two pages, not
        one, so a single coincidental 4-byte match elsewhere can't trigger
        this - confirmed absent from every Gen3 MBB and 131,200-byte file
        checked (0 of 418 plus 453), present in 100% of 131,328-byte files
        checked (291 of 291)."""
        if len(buf) < cls.PAGE_SIZE * 3:
            return False
        return (bytes(buf[cls.PAGE_SIZE:cls.PAGE_SIZE + 4]) == cls.PAGE_MARKER
                and bytes(buf[cls.PAGE_SIZE * 2:cls.PAGE_SIZE * 2 + 4]) == cls.PAGE_MARKER)

    @classmethod
    def fst_bms_page_stats(cls, buf):
        """Page counts for an FST/Gen3 BMS file, split into 128-byte pages.
        Page 0 is the header page; total_pages counts the whole pages after
        it. A blank page (one byte value throughout) and a marker-plus-erased
        page (the page marker followed by 0xff) are left out of
        distinct_pages (distinct by exact content) and repeated_pages
        (byte-identical to the page before)."""
        size = cls.PAGE_SIZE
        erased = cls.PAGE_MARKER + b'\xff' * (size - len(cls.PAGE_MARKER))
        pages = [bytes(buf[i:i + size]) for i in range(0, len(buf) - size + 1, size)]
        data = pages[1:]

        def counted(page):
            return len(set(page)) > 1 and page != erased

        return OrderedDict([
            ('page_size', size),
            ('total_pages', len(data)),
            ('distinct_pages', len({p for p in data if counted(p)})),
            ('repeated_pages', sum(1 for i in range(1, len(pages))
                                   if pages[i] == pages[i - 1] and counted(pages[i]))),
        ])

    @classmethod
    def _marker_corrupted_entry(cls, event_suffix, corrupted_byte_count, undecoded_tail):
        """A synthetic entry for bytes the page marker destroyed - either an
        entry's type/timestamp header (found via a real 0xb2) or its entire
        header including 0xb2 itself (recovered from a gap the resync walk
        would otherwise silently skip). corrupted_byte_count covers exactly
        the marker's own bytes (plus, for a recovered gap, whatever
        unreadable bytes preceded it - never guessed at, just counted);
        undecoded_tail is what's left after the marker, real surviving
        bytes of unknown type, kept raw rather than interpreted. Per the
        standing text-rendering convention (Gen2.corrupted_span_display /
        undecoded_hex_display / mark_bytes_corrupted)."""
        structured_data = {}
        cls.mark_bytes_corrupted(structured_data, corrupted_byte_count)
        conditions = cls.corrupted_span_display(corrupted_byte_count)
        if undecoded_tail:
            structured_data['raw_hex'] = bytes(undecoded_tail).hex()
            conditions += cls.undecoded_hex_display(undecoded_tail)
        return {
            'event': 'Corrupted Entry' + event_suffix,
            'conditions': conditions,
            'structured_data': structured_data,
            'time': 'Unknown',
            'original_timestamp': None,
            'message_type': 'CORRUPTED',
            'log_level': 'WARNING',
        }

    @classmethod
    def _enumerate_structured_fields(cls, data, prefix=''):
        """Every (dotted path, value) leaf pair in a decoder's
        structured_data, excluding raw_hex (undecoded bytes are never a
        corruption candidate, they are already marked undecoded). Same path
        convention used throughout analysis/decode_coverage_partials_and_marker.md
        (dot for a dict key, [i] for a list index)."""
        out = []
        if isinstance(data, dict):
            for k, v in data.items():
                if k == 'raw_hex':
                    continue
                p = f'{prefix}.{k}' if prefix else str(k)
                if isinstance(v, (dict, list)):
                    out.extend(cls._enumerate_structured_fields(v, p))
                else:
                    out.append((p, v))
        elif isinstance(data, list):
            for i, v in enumerate(data):
                p = f'{prefix}[{i}]'
                if isinstance(v, (dict, list)):
                    out.extend(cls._enumerate_structured_fields(v, p))
                else:
                    out.append((p, v))
        return out

    @classmethod
    def _set_structured_field(cls, data, path, value):
        """Navigate a dotted path as produced by _enumerate_structured_fields
        and overwrite that one leaf value in place."""
        parts = []
        for part in path.split('.'):
            if '[' in part:
                key, idx = part[:part.index('[')], int(part[part.index('[') + 1:-1])
                if key:
                    parts.append(key)
                parts.append(idx)
            else:
                parts.append(part)
        node = data
        for p in parts[:-1]:
            node = node[p]
        node[parts[-1]] = value

    # Gen3 BMS cell telemetry (0x4B/0x4C/0x4D) records that the 128-byte page
    # marker damaged in a way bms_cell_telemetry() cannot accept on its own
    # (analysis/gen3_declined.md). The marker overwrites four bytes in place;
    # where it lands decides what the decoder sees:
    #   - on payload bytes 0-3, the sub-second prefix reads far out of range,
    #     so the sub-second check declines a record that is otherwise intact.
    #   - on an 0xfe escape byte, its pair no longer combines, so the record
    #     unescapes one byte longer than its real length and the length check
    #     declines it; every byte after the marker sits one place late.
    # Only the paged walker calls this, with the marker's own position in the
    # file, so a repair is made only where the marker explains the decline.
    MARKER_REPAIR_TYPES = frozenset([0x4b, 0x4c, 0x4d])
    # Gen3 BMS record types outside the cell telemetry that the same repairs
    # apply to in a BMS log, with their valid lengths.
    MARKER_REPAIR_OTHER_LENGTHS = {0x4e: (95,), 0x4f: (28,), 0x51: (28,), 0x53: (28,), 0x7b: (28,),
                                   0x70: (20,), 0x71: (20,)}

    @classmethod
    def _marker_repair_lengths(cls, message_type):
        """The valid payload lengths of a type the marker repairs handle."""
        if message_type in cls.BMS_CELL_TELEMETRY_TIERS:
            return cls.BMS_CELL_TELEMETRY_TIERS[message_type][1]
        return cls.MARKER_REPAIR_OTHER_LENGTHS.get(message_type, ())

    @classmethod
    def stamp_wiped_length(cls, buf, gap_start, next_start):
        """The length of an entry at buf[gap_start:next_start] whose 0xb2, or
        0xb2 and length byte, the download stamp overwrote, else None.

        When the main board relays a paged BMS log it writes the page marker
        (PAGE_MARKER) at each 128-byte page start. Where that lands on an
        entry's first bytes, the walk finds no 0xb2 there and the entry is
        an unvisited gap after the entry before it, which ends inside the
        marker. The entry's type byte, time and payload survive:
          - marker ending on the 0xb2 (the previous entry ends 3 bytes into
            the marker): the length byte survives, and the entry is taken
            when that length ends exactly at the next 0xb2;
          - marker ending on the length byte (2 bytes in): the type must have
            fixed payload lengths (_marker_repair_lengths), and exactly one of
            them must end exactly at the next 0xb2 (escape pairs counted).
        0xb2 never occurs inside an entry (it is escaped from the type byte
        on), so the next 0xb2 is where the next entry starts."""
        if next_start >= len(buf) or buf[next_start] != 0xb2 or next_start - gap_start < 7:
            return None
        for into in (3, 2):
            marker_at = gap_start - into
            if marker_at <= 0 or marker_at % cls.PAGE_SIZE \
                    or bytes(buf[marker_at:marker_at + 4]) != cls.PAGE_MARKER:
                continue
            if into == 3:
                return buf[gap_start + 1] if gap_start + buf[gap_start + 1] == next_start else None
            ends = []
            for payload_length in cls._marker_repair_lengths(buf[gap_start + 2]):
                # escaped end of the type byte, 4 time bytes and the payload
                i, count, want = gap_start + 2, 0, 5 + payload_length
                while i < next_start and count < want:
                    i += 2 if buf[i] == 0xfe and i + 1 < next_start else 1
                    count += 1
                if count == want and i == next_start:
                    ends.append(i)
            return next_start - gap_start if len(ends) == 1 else None
        return None
    # The shared 6-byte prefix (fst_entry_prefix): (field, first byte, end).
    PREFIX_FIELD_BYTES = (('subsecond_us', 0, 4), ('sequence', 4, 5), ('marker', 5, 6))

    @staticmethod
    def _unescaped_index_map(escaped):
        """For every byte of an escaped entry body, its index in the
        unescaped block: both bytes of an 0xfe escape pair map to the one
        byte they decode to (unescape_block pairs them left to right)."""
        out = []
        i = j = 0
        while i < len(escaped):
            if escaped[i] == 0xfe and i + 1 < len(escaped):
                out.extend((j, j))
                i += 2
            else:
                out.append(j)
                i += 1
            j += 1
        return out

    @classmethod
    def _marker_payload_spans(cls, buf, start, end):
        """Every page marker that overlaps the entry at buf[start:end], as
        (lo, hi, whole): its [lo, hi) range in payload offsets (the unescaped
        block from byte 5 on; negative where it covers the type or timestamp)
        and whether all four marker bytes lie inside the entry body."""
        escaped_start = start + 2
        escaped = bytes(buf[escaped_start:end])
        if not escaped:
            return []
        index = cls._unescaped_index_map(escaped)
        window_start = max(0, escaped_start - 3)
        window = bytes(buf[window_start:end + 3])
        spans = []
        pos = window.find(cls.PAGE_MARKER)
        while pos != -1:
            rel = window_start + pos - escaped_start
            lo, hi = max(0, rel), min(len(escaped), rel + 4)
            if hi > lo:
                spans.append((index[lo] - 5, index[hi - 1] - 4, rel >= 0 and rel + 4 <= len(escaped)))
            pos = window.find(cls.PAGE_MARKER, pos + 1)
        return spans

    @classmethod
    def _withhold_payload_fields(cls, structured_data, names):
        """Withhold the named fields (set them to None) and list them in
        corrupted_fields, the same way _withhold_marker_corrupted_fields does;
        with no names (the marker covered no decoded field) nothing is set."""
        if not names:
            return
        for path in names:
            cls._set_structured_field(structured_data, path, None)
        structured_data['corrupted_fields'] = sorted(names)

    @classmethod
    def _repair_marker_prefix(cls, message_type, message, spans, entry_parser):
        """A record at a valid length whose sub-second is out of range because
        a whole marker sits at payload offset 0, 1 or 2: decode it with the
        marker bytes zeroed and withhold the prefix fields the marker covers.
        Returns the entry, or None when the marker does not explain the
        decline."""
        if len(message) not in cls._marker_repair_lengths(message_type):
            return None
        if cls.fst_entry_prefix(message)['subsecond_us'] <= cls.FST_SUBSECOND_MAX_US:
            return None
        span = next(((lo, hi) for lo, hi, whole in spans if whole and 0 <= lo <= 2), None)
        if span is None:
            return None
        lo, hi = span
        neutral = bytearray(message)
        neutral[lo:hi] = bytes(hi - lo)
        entry = entry_parser(neutral)
        structured_data = entry.get('structured_data')
        if not structured_data:
            return None
        structured_data['raw_hex'] = bytes(message).hex()
        cls._withhold_payload_fields(
            structured_data, [name for name, a, b in cls.PREFIX_FIELD_BYTES if a < hi and lo < b])
        return entry

    @classmethod
    def _fields_touching(cls, entry_parser, payload, lo, hi, baseline):
        """The structured fields of a decoded payload whose bytes include any
        of payload[lo:hi]: prefix fields by their byte ranges, every other
        field by redecoding with that range filled with 0x00 and then 0xAA
        (the prefix bytes are left alone, so the sub-second stays in range)
        and comparing with the baseline fields. None when a filled decode is
        declined, since the fields then cannot be told apart."""
        touched = {name for name, a, b in cls.PREFIX_FIELD_BYTES if a < hi and lo < b}
        body_lo = max(lo, cls.PREFIX_FIELD_BYTES[-1][2])
        if body_lo >= hi:
            return touched
        missing = object()
        for filler in (0x00, 0xAA):
            modified = bytearray(payload)
            modified[body_lo:hi] = bytes([filler]) * (hi - body_lo)
            fields = dict(cls._enumerate_structured_fields(entry_parser(modified).get('structured_data') or {}))
            if not fields:
                return None
            for path in set(baseline) | set(fields):
                if baseline.get(path, missing) != fields.get(path, missing):
                    touched.add(path)
        return touched

    # The only bytes an 0xfe escape pairs with: 0xb2 is written fe 4d and
    # 0xfe is written fe 01 (the datasheet's byte stuffing).
    ESCAPE_PARTNERS = frozenset([0x4d, 0x01])

    @classmethod
    def _repair_marker_extra_byte(cls, message_type, message, spans, entry_parser):
        """A record one byte longer than a valid length with a marker over
        part of it: the marker overwrote an 0xfe escape byte, so the escape's
        partner stayed as a byte of its own. The extra byte lies inside the
        marker, or is the partner just after it, so dropping one byte inside
        the marker puts every byte after the marker back at its own offset.

        - A whole marker inside the payload: its four bytes stood for three
          bytes of the record, which are lost. The byte after it is the
          record's own unless it reads 0x4d or 0x01, when it may be the
          partner of the overwritten escape (its value then is not the
          byte's). Only the fields with a lost byte are withheld.
        - A whole marker over the four time bytes: the overwritten escape was
          in the time, so the first payload byte is the last time byte (or
          the escape's partner); it is dropped and the payload that follows
          is intact.
        - A marker that runs past either end of the entry body or the
          payload: every field touching the marker's span or the byte either
          side of it is withheld, as the exact lost bytes cannot be placed.

        Lost bytes are read as 0 for the decode (a marker over the sub-second
        prefix would otherwise push it out of range). Returns the entry, or
        None when the marker does not explain the extra byte or the fields
        cannot be placed."""
        if len(message) - 1 not in cls._marker_repair_lengths(message_type):
            return None
        inside = next(((lo, hi, whole) for lo, hi, whole in spans
                       if max(lo, 0) < min(hi, len(message))), None)
        if inside is None:
            if not any(whole and (lo, hi) == (-4, 0) for lo, hi, whole in spans):
                return None
            realigned = bytearray(message[1:])
            lost_lo = lost_hi = withhold_lo = withhold_hi = 0
        else:
            lo, hi, whole = inside
            lo, hi = max(lo, 0), min(hi, len(message))
            realigned = bytearray(message[:lo] + message[lo + 1:])
            if whole and hi - lo == 4 and hi < len(message):
                lost_lo, lost_hi = lo, lo + 3
                withhold_lo, withhold_hi = lo, lost_hi + (message[hi] in cls.ESCAPE_PARTNERS)
            else:
                lost_lo, lost_hi = lo, min(hi, len(realigned))
                withhold_lo, withhold_hi = max(lo - 1, 0), min(hi, len(realigned))
        decoded = bytearray(realigned)
        decoded[lost_lo:lost_hi] = bytes(lost_hi - lost_lo)
        entry = entry_parser(decoded)
        structured_data = entry.get('structured_data')
        if not structured_data:
            return None
        if 'raw_hex' in structured_data:
            structured_data['raw_hex'] = bytes(realigned).hex()
        baseline = dict(cls._enumerate_structured_fields(structured_data))
        touched = cls._fields_touching(entry_parser, decoded, withhold_lo, withhold_hi, baseline)
        if touched is None:
            return None
        if message_type in cls.BMS_CELL_TELEMETRY_TIERS:
            cls._restore_cell_rule_readings(structured_data, message_type, decoded,
                                            cls._cell_rule_fields_in(message_type, withhold_lo, withhold_hi),
                                            touched)
        cls._withhold_payload_fields(structured_data, touched)
        return entry

    @classmethod
    def _withhold_repeated_page_fields(cls, structured_data, entry_parser, message, buf, start, end):
        """For an entry at buf[start:end] that crosses a page boundary where
        the page after the boundary is a byte-for-byte copy of the page before
        it: withhold every field with a byte at or after the boundary (those
        bytes are the copy's, not the entry's); every field when message is
        None (a marker-repaired record, whose bytes no longer sit at the
        entry's offsets). Returns True when it withheld anything."""
        size = cls.PAGE_SIZE
        boundary = next((b for b in range((start // size + 1) * size, end, size)
                         if b + size <= len(buf) and buf[b - size:b] == buf[b:b + size]), None)
        if boundary is None:
            return False
        escaped = bytes(buf[start + 2:end])
        rel = boundary - (start + 2)
        lo = cls._unescaped_index_map(escaped)[rel] - 5 if 0 <= rel < len(escaped) else -5
        baseline = dict(cls._enumerate_structured_fields(structured_data))
        names = set(baseline) if lo <= 0 or message is None else \
            cls._fields_touching(entry_parser, message, lo, len(message), baseline)
        if names is None:
            names = set(baseline)
        names = {n for n in names if n != 'corrupted_fields' and n in baseline and baseline[n] is not None}
        if not names:
            return False
        cls._withhold_payload_fields(structured_data, names | set(structured_data.get('corrupted_fields') or []))
        return True

    @classmethod
    def _repair_marker_damage(cls, message_type, message, buf, start, end, entry_parser):
        """The marker repairs above, tried in turn for a declined 0x4B/0x4C/0x4D
        record in a paged BMS file; None when no marker explains the decline."""
        spans = cls._marker_payload_spans(buf, start, end)
        if not spans:
            return None
        return (cls._repair_marker_prefix(message_type, message, spans, entry_parser)
                or cls._repair_marker_extra_byte(message_type, message, spans, entry_parser))

    @classmethod
    def _withhold_marker_corrupted_fields(cls, structured_data, entry_parser, buf, start, end, message_type):
        """If any decoded (non-raw_hex) field's own source bytes overlap the
        page marker, withhold that field's value instead of showing one the
        marker may have altered - the original bytes are gone, so the value
        cannot be recovered or verified. Detected the same way analysis/
        decode_coverage_partials_and_marker.md's own audit did: redecode the
        entry's raw (still-escaped) bytes with the marker's own byte range
        replaced by two different fillers (0x00, then 0xAA); any field whose
        decoded value differs from the baseline under either filler had its
        source bytes overwritten by the marker. Generic by construction - no
        per-type field list to keep in sync as decoders change.

        Mutates structured_data in place. Never sets bytes_corrupted /
        corrupted_byte_count - those mean the entry's own type or header was
        destroyed, a different and more severe condition the coverage
        audit's Corrupted Entry % depends on; this is a same-entry,
        per-field concern only.

        Takes the raw buffer and this entry's own [start, end) span rather
        than an already-sliced raw_escaped copy: the marker can straddle two
        entries' boundary (up to 3 of its 4 bytes on either side belong to a
        neighbor), so detection searches a window 3 bytes wider on each side
        and clips each occurrence to this entry's own [start+2, end) range -
        requiring the full 4-byte pattern to be locally contained within one
        entry's own bytes silently missed these, found only by this fix's
        own full-dataset regression (analysis/
        marker_masking_and_duplicate_entries.md's reconciliation section)."""
        escaped_start = start + 2
        raw_escaped = bytes(buf[escaped_start:end])
        if not raw_escaped:
            return
        window_start = max(0, escaped_start - 3)
        window = bytes(buf[window_start:end + 3])
        marker_at = []
        pos = window.find(cls.PAGE_MARKER)
        while pos != -1:
            abs_pos = window_start + pos
            rel_start = max(0, abs_pos - escaped_start)
            rel_end = min(len(raw_escaped), abs_pos + 4 - escaped_start)
            if rel_end > rel_start:
                marker_at.append((rel_start, rel_end))
            pos = window.find(cls.PAGE_MARKER, pos + 1)
        if not marker_at:
            return

        baseline_fields = dict(cls._enumerate_structured_fields(structured_data))
        if not baseline_fields:
            return

        contaminated = set()
        rule_damaged = set()
        capacity_damaged = {}
        try:
            original_message = bytes(BinaryTools.unescape_block(bytearray(raw_escaped))[0x05:])
        except Exception:
            original_message = None
        for filler in (0x00, 0xAA):
            modified = bytearray(raw_escaped)
            for rel_start, rel_end in marker_at:
                modified[rel_start:rel_end] = bytes([filler]) * (rel_end - rel_start)
            try:
                modified_unescaped = BinaryTools.unescape_block(modified)
            except Exception:
                continue
            if (len(modified_unescaped) < 4
                    or bytes(modified_unescaped[0:4]) == cls.PAGE_MARKER
                    or cls.type_from_block(modified_unescaped) != message_type):
                # The perturbation itself pushed this entry into looking
                # type-destroyed, or changed its own type id - a more severe
                # effect than a single field changing value. Not observed in
                # the dataset the audit checked (0 of ~75,000 marker-touched
                # entries), but handled conservatively rather than assumed
                # impossible: skip this filler run rather than compare
                # fields across two different decodes of two different types.
                continue
            try:
                modified_entry = entry_parser(modified_unescaped[0x05:])
            except Exception:
                # Not testable under this filler (the audit's own dataset
                # had zero such cases too); skip rather than guess.
                continue
            modified_fields = dict(cls._enumerate_structured_fields(
                modified_entry.get('structured_data') or {}))
            _missing = object()
            for path in set(baseline_fields) | set(modified_fields):
                if baseline_fields.get(path, _missing) != modified_fields.get(path, _missing):
                    contaminated.add(path)
            if original_message is not None and message_type in cls.BMS_CELL_TELEMETRY_TIERS:
                rule_damaged |= cls._cell_rule_fields_changed(message_type, original_message, modified_unescaped[0x05:])
                cls._capacity_bytes_changed(capacity_damaged, message_type, original_message, modified_unescaped[0x05:])

        if rule_damaged:
            cls._restore_cell_rule_readings(structured_data, message_type, original_message, rule_damaged, contaminated)
        if capacity_damaged:
            cls._restore_capacity_readings(structured_data, message_type, original_message, capacity_damaged, contaminated)
        if contaminated:
            for path in contaminated:
                cls._set_structured_field(structured_data, path, None)
            structured_data['corrupted_fields'] = sorted(contaminated)

    @classmethod
    def _sort_timestamp_for(cls, entry):
        """Same time_str -> sort_timestamp logic
        LogData._collect_and_process_entries' REV0/REV1/REV3 loop already
        uses, factored out so collect_paged_bms_entries can build
        (sort_timestamp, entry, entry_num) tuples in exactly the same shape."""
        time_str = entry.get('time', '0')
        if isinstance(time_str, str) and time_str.isdigit():
            return int(time_str)
        try:
            try:
                parsed_time = datetime.strptime(time_str, ZERO_TIME_FORMAT)
            except ValueError:
                parsed_time = datetime.strptime(time_str, '%m/%d/%Y %H:%M:%S')
            return 0 if calendar.timegm(parsed_time.timetuple()) > cls.clock_max() else parsed_time.timestamp()
        except Exception:
            return 0

    # FST/Gen3 downloads can contain the same bytes more than once: whole
    # 128-byte blocks repeated back to back, larger regions repeated at a
    # distance, and occasional single entries copied elsewhere. Each copy
    # decodes to an identical entry. An entry is a duplicate when its whole
    # unescaped content (type, seconds, sub-second, sequence, marker and
    # payload) equals an earlier entry's in the same file, in file order; the
    # first occurrence is kept. Entries that differ only in sub-second,
    # sequence or seconds are separate log writes and are never duplicates.
    # One exception: an isolated copy (fewer than DUPLICATE_CONTEXT_BYTES
    # matching bytes around the two copies, counting both sides) whose
    # sub-second is 999,999 is kept, because the firmware repeats that value
    # while its clock runs behind, so identical writes there can be genuine.
    DUPLICATE_CONTEXT_BYTES = 64
    DUPLICATE_MIN_ENTRY_BYTES = 11      # type, seconds, sub-second, sequence, marker
    SUBSECOND_CLAMP_US = 999999

    # FST/Gen3 log header entry (type 0xfb), offsets in the un-escaped entry
    # including its 0xb2 and length bytes. The device name field is 10 bytes
    # at 0x0d. The BMS fields follow John Myers' (atomicdog) Gen3 datasheet.
    FST_DEVICE_NAME_WINDOW = (0x0b, 0x12)   # device name searched within these bytes
    FST_BMS_HEADER_FIELDS = (
        # (header key, offset, size, kind)
        ('Module model', 0x17, 16, 'text'),
        ('BMS serial number', 0x38, 16, 'serial'),
        ('BCBM id', 0x48, 16, 'serial'),
        ('Firmware part', 0x58, 16, 'part'),
        ('Firmware rev.', 0x68, 2, 'u16'),
        ('Firmware build', 0x6a, 2, 'u16'),
    )
    FST_BMS_ANCHOR = re.compile(rb'\d\d-\d{5}\x00')   # firmware part, e.g. 75-08274
    # Entry types that occur on one FST/Gen3 board only (datasheet type lists:
    # MBB 0x46-0x54, BMS 0x4b-0x8d; 0xfb and 0xfd are written by both).
    FST_MBB_ONLY_TYPES = range(0x46, 0x4b)
    FST_BMS_ONLY_TYPES = range(0x55, 0x8e)

    @classmethod
    def fst_header_entry(cls, raw):
        """The un-escaped first entry of an FST/Gen3 file, 0xb2 and length
        byte included, or None when the file does not start with one."""
        if not cls.is_fst_platform_file(raw):
            return None
        length = raw[1]
        return bytes([raw[0], length]) + bytes(BinaryTools.unescape_block(bytearray(raw[2:length])))

    @classmethod
    def fst_device_name(cls, header):
        """'MBB' or 'BMS' from the device name field of an un-escaped FST/Gen3
        header entry, or None. A byte lost or added during download moves or
        damages the name, so it is searched a few bytes either side of 0x0d:
        'MBB', 'BMS' (which also matches the 'BBMS' damage), and 'MS' followed
        by a NUL, the 'BMS' damage where the 'B' is lost."""
        lo, hi = cls.FST_DEVICE_NAME_WINDOW
        window = header[lo:hi]
        found = {name for name in ('MBB', 'BMS') if name.encode() in window}
        if not found and b'MS\x00' in window:
            found = {'BMS'}
        return found.pop() if len(found) == 1 else None

    @classmethod
    def fst_board_from_entry_types(cls, raw):
        """'MBB' or 'BMS' from entry types that occur on one FST/Gen3 board
        only, or None. Used when the header's device name is unreadable. The
        paged BMS page marker is BMS only; otherwise the 0xb2-framed entries
        are walked by their length bytes and their type bytes are counted
        against FST_MBB_ONLY_TYPES and FST_BMS_ONLY_TYPES. The answer is
        given only when one side has hits and the other has none."""
        if cls.is_paged_bms_format(raw):
            return 'BMS'
        mbb = bms = 0
        pos = raw.find(b'\xb2')
        while 0 <= pos < len(raw) - 2:
            length = raw[pos + 1]
            entry_type = raw[pos + 2]
            if entry_type in cls.FST_MBB_ONLY_TYPES:
                mbb += 1
            elif entry_type in cls.FST_BMS_ONLY_TYPES:
                bms += 1
            pos = raw.find(b'\xb2', pos + max(length, 2))
        if mbb and not bms:
            return 'MBB'
        if bms and not mbb:
            return 'BMS'
        return None

    @classmethod
    def fst_log_type(cls, raw):
        """'MBB' or 'BMS' for an FST/Gen3 file: the header's device name,
        else entry-type evidence; None when neither decides."""
        header = cls.fst_header_entry(raw)
        if header is None:
            return None
        return cls.fst_device_name(header) or cls.fst_board_from_entry_types(raw)

    @classmethod
    def fst_bms_header_shift(cls, header):
        """The one-byte shift (0, -1 or +1) of an un-escaped FST/Gen3 BMS
        header entry, taken from the firmware part field (see
        fst_bms_header_fields), or None when it is not found."""
        for candidate in (0, -1, 1):
            start = 0x58 + candidate
            if cls.FST_BMS_ANCHOR.match(header, start, start + 16):
                return candidate
        return None

    @classmethod
    def fst_bms_header_fields(cls, header):
        """The BMS fields of an un-escaped FST/Gen3 BMS header entry, as an
        ordered list of (header key, value). Readable fields only: a field is
        left out when it is not where it should be.

        A byte lost before the device name moves every later field one byte
        early; a byte added inside the device name ('BBMS', with one NUL pad
        dropped) leaves them in place. The shift is taken from the firmware
        part field (two digits, a dash, five digits, NUL) at its datasheet
        offset or one byte either side. Without that anchor nothing is shown,
        rather than values read at a guessed position. Text fields must be
        printable and NUL-terminated inside the field; a text field that
        fails, or a number past the end of the entry, is left out."""
        shift = cls.fst_bms_header_shift(header)
        if shift is None:
            return []
        fields = []
        for key, offset, size, kind in cls.FST_BMS_HEADER_FIELDS:
            start = offset + shift
            if start + size > len(header):
                continue
            chunk = header[start:start + size]
            if kind == 'u16':
                fields.append((key, struct.unpack('<H', chunk)[0]))
                continue
            if b'\x00' not in chunk:
                continue
            text = chunk.split(b'\x00')[0].decode('ascii', 'replace')
            shape = {'text': r'[\x20-\x7e]{2,}', 'serial': r'[A-Za-z0-9-]{4,}', 'part': r'\d\d-\d{5}'}[kind]
            if re.fullmatch(shape, text):
                fields.append((key, text))
        return fields

    @classmethod
    def is_fst_platform_file(cls, raw):
        """True when a file starts with an FST/Gen3 system information entry:
        0xb2, a length byte, then type 0xfb. FST/Gen3 MBB and BMS downloads
        start this way; legacy-platform ring-buffer files, which the parser
        also reads as log_version REV3, start with an ordinary entry."""
        return len(raw) > 2 and raw[0] == 0xb2 and raw[2] == 0xfb

    @classmethod
    def duplicate_context_bytes(cls, buf, first, first_len, copy, copy_len):
        """Matching bytes immediately before and after two copies of an
        entry (each side counted up to DUPLICATE_CONTEXT_BYTES)."""
        limit = cls.DUPLICATE_CONTEXT_BYTES
        n = len(buf)
        back = 0
        while back < limit and first - back - 1 >= 0 and buf[first - back - 1] == buf[copy - back - 1]:
            back += 1
        fwd = 0
        a, b = first + first_len, copy + copy_len
        while fwd < limit and b + fwd < n and buf[a + fwd] == buf[b + fwd]:
            fwd += 1
        return back + fwd

    @classmethod
    def find_duplicate_entries(cls, buf, spans):
        """For a walk's entries, spans[i] is entry i's (start, length) in buf,
        or None for an entry with no bytes of its own (a recovered
        header-destroyed gap). Returns one dict per entry whose content
        repeats an earlier entry's: index, the index of the first
        occurrence, gap to the nearest earlier copy, context (the most
        matching context bytes against any earlier copy), sub-second, and
        keep (True for the isolated sub-second 999,999 exception)."""
        seen = {}
        found = []
        for i, span in enumerate(spans):
            if span is None:
                continue
            start, length = span
            if length <= 2:
                continue
            content = bytes(BinaryTools.unescape_block(buf[start + 2:start + length]))
            if len(content) < cls.DUPLICATE_MIN_ENTRY_BYTES:
                continue
            earlier = seen.get(content)
            if earlier is None:
                seen[content] = [(i, start, length)]
                continue
            # duplicate_context_bytes returns at most 2 * DUPLICATE_CONTEXT_BYTES
            # (that many bytes before and after), so the search stops at the first
            # copy that reaches it. The most recent copy is tried first: in files
            # that store one page many times in a row it is the one that reaches it.
            cap = 2 * cls.DUPLICATE_CONTEXT_BYTES
            context = 0
            for _, s0, l0 in reversed(earlier):
                context = max(context, cls.duplicate_context_bytes(buf, s0, l0, start, length))
                if context >= cap:
                    break
            subsecond = int.from_bytes(content[5:9], 'little')
            isolated = context < cls.DUPLICATE_CONTEXT_BYTES
            found.append({
                'index': i,
                'first': earlier[0][0],
                'gap': start - earlier[-1][1],
                'context': context,
                'subsecond': subsecond,
                'keep': isolated and subsecond == cls.SUBSECOND_CLAMP_US,
            })
            earlier.append((i, start, length))
        return found

    # A walked entry needs at least its type byte and 4 time bytes to be one.
    ERASED_MIN_BYTES = 5

    @classmethod
    def is_erased_span(cls, buf, span):
        """True when a walked entry's type, time and payload bytes (after the
        0xb2 and its length byte) are all 0xff: erased flash read as an
        entry. The bytes are taken up to the end of the span or the next
        0xb2 in it, whichever comes first, since erased flash can carry a
        length byte that runs into the next real entry. span is
        (start, length) in buf as the walkers record it, or None."""
        if span is None:
            return False
        start, length = span
        end = start + length
        nxt = buf.find(b'\xb2', start + 2, end)
        if nxt >= 0:
            end = nxt
        body = bytes(buf[start + 2:end])
        return len(body) >= cls.ERASED_MIN_BYTES and body == b'\xff' * len(body)

    @staticmethod
    def name_followed_entries(collected):
        """Set payload['follows_entry_number'] on each entry recovered and
        numbered after the walk's last (payload '_numbered_after_walk'): the
        entry number (1-based, as output) of the nearest earlier entry in log
        order that is not such an entry, or 0 when there is none.
        collected: (sort_timestamp, payload, entry_num) in log order."""
        follows = 0
        for _ts, payload, num in collected:
            if payload.get('_numbered_after_walk'):
                payload['follows_entry_number'] = follows
            else:
                follows = num + 1

    @classmethod
    def duplicate_entry_indices(cls, buf, collected, spans):
        """Indices in collected that drop_duplicate_entries drops."""
        recovered = {i for i, (_, payload, _) in enumerate(collected) if payload.get('frame_repair')}
        others = [None if i in recovered else span for i, span in enumerate(spans)]
        drop = {d['index'] for d in cls.find_duplicate_entries(buf, others) if not d['keep']}
        if recovered:
            drop |= {d['index'] for d in cls.find_duplicate_entries(buf, spans)
                     if not d['keep'] and d['index'] in recovered}
        return drop

    @classmethod
    def drop_duplicate_entries(cls, buf, collected, spans):
        """collected (the walk's (sort_timestamp, entry_payload, entry_num)
        list) without the duplicates find_duplicate_entries reports, except
        the ones it keeps. The rest keep their order and are numbered again
        from 0 in that order, the same way the paged walker numbers around
        a span it skips."""
        # Entries whose 0xb2 the download stamp wiped (frame_repair): the
        # other entries are compared only with each other, as without them,
        # and keep their numbers; a recovered entry is dropped when it repeats
        # any earlier entry, and the ones kept are numbered after the rest.
        recovered = {i for i, (_, payload, _) in enumerate(collected) if payload.get('frame_repair')}
        drop = cls.duplicate_entry_indices(buf, collected, spans)
        if not drop:
            return collected
        kept = [c for i, c in enumerate(collected) if i not in drop]
        if not drop - recovered:
            # the walk's entries keep the numbers they have
            out = [c for c in kept if not c[1].get('frame_repair')]
            n = 1 + max((num for _, _, num in out), default=-1)
        else:
            out = [(ts, payload, n) for n, (ts, payload, _) in
                   enumerate(c for c in kept if not c[1].get('frame_repair'))]
            n = len(out)
        for ts, payload, _ in kept:
            if payload.get('frame_repair'):
                out.append((ts, payload, n))
                n += 1
        order = {id(c[1]): k for k, c in enumerate(kept)}
        return sorted(out, key=lambda c: order[id(c[1])])

    # Some early FST/Gen3 BMS logs (131,200-byte files, BMS firmware 8-11)
    # store each 128-byte page many times in a row, and what was logged
    # between two distinct pages is not in the file. An entry that runs past
    # the end of its page then continues with bytes of whatever page was
    # stored next, usually not its own: text or the header of another entry.
    # A file has this layout when more than REPEATED_PAGE_SHARE of its pages
    # repeat the page before (fst_bms_page_stats).
    REPEATED_PAGE_SHARE = 0.10

    @classmethod
    def is_repeated_page_layout(cls, buf):
        """True when more than REPEATED_PAGE_SHARE of buf's 128-byte pages
        after the header page are byte-identical to the page before."""
        stats = cls.fst_bms_page_stats(buf)
        return stats['total_pages'] > 0 and stats['repeated_pages'] > cls.REPEATED_PAGE_SHARE * stats['total_pages']

    @classmethod
    def page_end_splices(cls, buf, spans):
        """Indices of the spans whose 0xb2 and length byte are the last two
        bytes of a 128-byte page that the next page repeats byte for byte:
        the entry's type byte and every byte after it are the copy's, and the
        entry's own bytes after its length are not in the file. Not an
        entry."""
        out = set()
        size = cls.PAGE_SIZE
        for i, span in enumerate(spans):
            if span is None:
                continue
            start = span[0]
            if start % size != size - 2:
                continue
            page = start - (size - 2)
            if page + 2 * size <= len(buf) and buf[page:page + size] == buf[page + size:page + 2 * size]:
                out.add(i)
        return out

    @classmethod
    def withhold_spliced_fields(cls, buf, collected, spans, parsers):
        """In a repeated-page layout file: for each decoded 0x4B/0x4C/0x4D
        entry that crosses a 128-byte page boundary where the entry stream
        does not continue (the byte after the entry is not the next entry's
        0xb2), withhold every structured field whose bytes lie at or after the
        boundary (set to None and listed in corrupted_fields). Those bytes
        belong to another page. collected and spans as the walk builds them;
        parsers is _entry_parsers() for the file. Returns the number of
        entries changed."""
        changed = 0
        for (_ts, payload, _num), span in zip(collected, spans):
            structured_data = payload.get('structured_data')
            if span is None or not structured_data:
                continue
            start, length = span
            end = start + length
            boundary = (start // cls.PAGE_SIZE + 1) * cls.PAGE_SIZE
            if end <= boundary or (end < len(buf) and buf[end] == 0xb2):
                continue
            escaped = bytes(buf[start + 2:end])
            try:
                block = BinaryTools.unescape_block(bytearray(escaped))
            except Exception:
                continue
            message_type = cls.type_from_block(block)
            entry_parser = parsers.get(message_type)
            if message_type not in cls.MARKER_REPAIR_TYPES or entry_parser is None:
                continue
            message = bytes(block[0x05:])
            rel = boundary - (start + 2)
            lo = cls._unescaped_index_map(escaped)[rel] - 5 if rel >= 0 else -5
            baseline = dict(cls._enumerate_structured_fields(structured_data))
            if lo <= 0:
                names = set(baseline)
            else:
                names = cls._fields_touching(entry_parser, message, lo, len(message), baseline)
                if names is None:
                    names = set(baseline)
            names -= {'corrupted_fields'}
            names = {n for n in names if n in baseline and baseline[n] is not None}
            damaged = cls._cell_rule_fields_in(message_type, lo, len(message))
            before = {k: structured_data.get(k) for k in cls.CELL_RULE_FIELD_BYTES}
            cls._restore_cell_rule_readings(structured_data, message_type, message, damaged, names)
            restored = any(structured_data.get(k) != v for k, v in before.items())
            if not names:
                changed += restored
                continue
            names |= set(structured_data.get('corrupted_fields') or [])
            cls._withhold_payload_fields(structured_data, names)
            changed += 1
        return changed

    # The fields of a 0x4B/0x4C/0x4D record that are not readings: the FST
    # prefix (checked before the record is decoded) and the raw bytes.
    CELL_TELEMETRY_KEEP = frozenset(['subsecond_us', 'sequence', 'marker', 'raw_hex'])

    @classmethod
    def cell_telemetry_damaged(cls, structured_data):
        """True when a 0x4B/0x4C/0x4D record shows a value no reading can
        have: a cell over 5.0 V, the high cell below the low cell, a pack over
        135 V, SOC over 110 or a current over 1,000 A (the classic Discharge
        level bounds; real rows of every BMS firmware stop well short of
        them). Only the values still shown count: one the page marker or a
        page splice covered is already withheld."""
        sd = structured_data
        mv = {k: None if sd.get(k) is None else sd[k] * 1000 for k in
              ('voltage_low_cell_volts', 'voltage_unloaded_cell_volts', 'voltage_high_cell_volts', 'pack_voltage_volts')}
        low, high = mv['voltage_low_cell_volts'], mv['voltage_high_cell_volts']
        return (cls.row_values_damaged(cells_mv=(low, high, mv['voltage_unloaded_cell_volts']),
                                       volts_mv=(mv['pack_voltage_volts'],), socs=(sd.get('state_of_charge_percent'),),
                                       amps=(sd.get('battery_current_amps'),))
                or (low is not None and high is not None and high < low))

    @classmethod
    def withhold_damaged_cell_telemetry(cls, collected):
        """For each decoded 0x4B/0x4C/0x4D entry in collected (the walk's
        (sort_timestamp, entry_payload, entry_num) list) that
        cell_telemetry_damaged() finds damaged: every value is withheld (null,
        listed in corrupted_fields with any already listed), except
        CELL_TELEMETRY_KEEP. Returns the number of entries changed."""
        changed = 0
        for _ts, payload, _num in collected:
            structured_data = payload.get('structured_data')
            if payload.get('message_type') not in ('0x4B', '0x4C', '0x4D') or not structured_data:
                continue
            if not cls.cell_telemetry_damaged(structured_data):
                continue
            names = {k for k, v in structured_data.items()
                     if v is not None and k not in cls.CELL_TELEMETRY_KEEP and k != 'corrupted_fields'}
            cls._withhold_payload_fields(structured_data, names | set(structured_data.get('corrupted_fields') or ()))
            changed += 1
        return changed

    @classmethod
    def collect_paged_bms_entries(cls, buf, logger, timezone_offset=None, verbosity_level=1, log_type=None, gen3_text=False,
                                  entry_spans=None):
        """Marker-aware entry walk for the FST/Gen3 BMS page format
        (is_paged_bms_format()). Builds the same (sort_timestamp,
        entry_payload, entry_num) list LogData._collect_and_process_entries'
        normal REV0/REV1/REV3 loop builds, so it plugs into the same
        downstream interpolation/filter/sort pipeline - but walks the whole
        buffer rather than a fixed entries_count budget (the recovered gap
        entries below have no 0xb2 of their own, so they're never counted
        in that budget; see analysis/fst_page_aware_walker.md for why a
        larger budget alone doesn't fix this without also detecting them).

        Two corrections over the normal walk, both confirmed at full
        population scale (291 files) before implementing:

        - Type destroyed: a real entry is found (0xb2 and length intact),
          but the marker overwrote its type byte and part of its
          timestamp (unescaped_block[0:4] == PAGE_MARKER). Today this
          silently misreads as type 0x00 ("Board Status", a real, different
          type) - confirmed on 5,186 entries. The type and timestamp are
          unrecoverable; the rest of the entry (from byte 4 on) is intact
          and kept in raw_hex.
        - Header destroyed: the marker overwrote the entry's own 0xb2 (and
          usually its length and type too), so the normal resync walk finds
          no 0xb2 there and silently treats the whole span as filler,
          invisible in the output. Recovered when the marker sits within
          the first 3 bytes of the otherwise-unexplained gap before the
          next real 0xb2 (at least 8 bytes total) and real data - not just
          fill - follows the marker; confirmed on 11,136 such gaps, 97.6%
          of every gap this shape could apply to. Where the marker sits
          directly after a surviving 0xb2 (its length byte reads 0), that
          0xb2 is not reported as a separate one-byte entry: the recovered
          gap entry stands for it, and its entry number is left unused.

        Anything else - a marker elsewhere inside an otherwise normal
        entry, a gap that doesn't fit either shape, a marker on a page
        that was never written (all-0xff) - is left exactly as the normal
        walk already handles it. No byte is reconstructed or guessed at
        anywhere in this function.

        log_type is threaded through to _entry_parsers() for the same
        0x10/0x11 file-type routing parse_entry() applies (see
        analysis/mbb_dispatch_fix.md). This walker only ever runs on the
        131,328-byte FST/Gen3 BMS page format (is_paged_bms_format()),
        which is BMS-only in every file checked, so passing 'BMS' or
        omitting log_type has the same effect in practice; it is threaded
        through anyway so the two walkers stay consistent rather than one
        silently depending on a platform fact the other doesn't rely on.

        entry_spans, when given, receives each collected entry's (start,
        length) in buf, or None for a recovered header-destroyed gap entry,
        in the same order as the returned list (for drop_duplicate_entries).
        """
        n = len(buf)
        parsers = cls._entry_parsers(log_type, gen3_text=gen3_text)

        # Pass 1: find every entry's (start, length) exactly as the normal
        # resync walk does - same header search, same zero-length handling
        # (a corrupted/absent length byte still yields a span, one byte
        # wide, so the walk cannot freeze) - but unbounded by any
        # entries_count budget, so it reaches the true end of the buffer.
        # This is deliberately a separate pass from Pass 2 below: computing
        # gaps from each entry's own recorded span, rather than from
        # wherever a single combined pass's read_pos happens to be at any
        # given moment, is what makes a zero-length entry's own zero-length
        # handling (which jumps straight to the next real 0xb2) not also
        # silently jump over a marker sitting in the region it jumps past -
        # a real bug an earlier, single-pass version of this function had.
        spans = []
        read_pos = 0
        while read_pos < n:
            addr = read_pos
            while addr < n and buf[addr] != 0xb2:
                addr += 1
            if addr >= n:
                break
            length = buf[addr + 1] if addr + 1 < n else 0
            spans.append((addr, addr + length if length > 0 else addr + 1, length))
            if length > 0:
                read_pos = addr + length
            else:
                nxt = buf.find(b'\xb2', addr + 1)
                read_pos = nxt if nxt > read_pos else read_pos + 1

        collected = []
        entry_num = 0

        def add(entry, span, recovered=False):
            nonlocal entry_num
            if recovered:
                # Numbered after the walk's last entry and placed by its own
                # time only, so every other entry keeps its number and time
                # (the D16 rule for recovered entries; see the caller)
                entry['frame_repair'] = 'download_stamp'
                entry['_placement_raw'] = None
                entry['_numbered_after_walk'] = True
                collected.append((cls._sort_timestamp_for(entry), entry, None))
            else:
                collected.append((cls._sort_timestamp_for(entry), entry, entry_num))
                entry_num += 1
            if entry_spans is not None:
                entry_spans.append(span)

        # Pass 2: walk the spans in byte order, emitting the recovered gap
        # entry immediately before the real entry that follows it -
        # collected_entries must stay in byte order, not "all gaps then all
        # entries", since interpolate_missing_timestamps() (called on this
        # function's return value, same as the normal walk's) fills in a
        # missing timestamp - true for every entry here, gap or type-
        # destroyed alike - from its neighbors' position in the list, not
        # from entry_num.
        def header_destroyed(gap):
            # The marker within the first 3 bytes of a gap of at least 8
            # bytes, with real data (not just fill) after it: the marker's
            # position in the gap, else None.
            marker_pos = gap.find(cls.PAGE_MARKER)
            if marker_pos != -1 and marker_pos <= 3 and len(gap) >= 8 and set(gap[marker_pos + 4:]) - {0xff}:
                return marker_pos
            return None

        def walk_entry(start, length, recovered=False):
            # Decode the entry at buf[start:start + length] and add it. recovered: an entry whose
            # 0xb2 (and length byte) the download stamp wiped (stamp_wiped_length)
            try:
                unescaped_block = BinaryTools.unescape_block(buf[start + 2:start + length])
            except Exception as e:
                logger.warning(f'Error parsing entry at {start}: {e}')
                return

            if len(unescaped_block) >= 4 and bytes(unescaped_block[0:4]) == cls.PAGE_MARKER:
                add(cls._marker_corrupted_entry(' (type destroyed)', 4, unescaped_block[4:]), (start, length))
                return

            message_type = cls.type_from_block(unescaped_block)
            message = unescaped_block[0x05:]
            entry_parser = parsers.get(message_type)
            try:
                if entry_parser:
                    entry = entry_parser(message)
                else:
                    entry = cls.unhandled_entry_format(message_type, message)
            except Exception:
                entry = cls.unhandled_entry_format(message_type, message)
                entry['event'] = 'Exception caught: ' + entry['event']

            # A 0x4B/0x4C/0x4D record the decoder declined because the page
            # marker damaged it: decode what survived and withhold what the
            # marker covered. The withholding is exact here, so the filler
            # probe below is not run on a repaired record.
            repaired = None
            if (entry_parser and entry.get('structured_data') is None
                    and (message_type in cls.MARKER_REPAIR_TYPES
                         or (log_type == LogFile.log_type_bms and message_type in cls.MARKER_REPAIR_OTHER_LENGTHS))):
                repaired = cls._repair_marker_damage(
                    message_type, message, buf, start, start + length, entry_parser)
                if repaired is not None:
                    entry = repaired

            if (entry_parser and repaired is None and entry.get('structured_data') is not None
                    and not entry.get('text_restored')):
                # (a line restored from the template table takes its structured numbers from the
                # surviving digits of the restored text, not from marker-overwritten bytes, so the
                # contamination probe does not apply to it)
                cls._withhold_marker_corrupted_fields(
                    entry['structured_data'], entry_parser, buf, start, start + length, message_type)

            # A record of those other types that runs on into a page the file
            # repeats: the bytes after the page boundary are the repeated
            # page's, not the record's, so the fields there are withheld.
            if (entry_parser and log_type == LogFile.log_type_bms
                    and message_type in cls.MARKER_REPAIR_OTHER_LENGTHS
                    and entry.get('structured_data') is not None):
                cls._withhold_repeated_page_fields(
                    entry['structured_data'], entry_parser, message if repaired is None else None,
                    buf, start, start + length)

            entry['time'] = cls.timestamp_from_event(unescaped_block, timezone_offset=timezone_offset)
            entry['original_timestamp'] = BinaryTools.unpack('uint32', unescaped_block, 0x01)
            if 'structured_data' not in entry:
                improved_event, improved_conditions, *_rest = improve_message_parsing(
                    entry.get('event', ''), entry.get('conditions', ''),
                    verbosity_level=verbosity_level, logger=logger)
                entry['event'] = improved_event
                entry['conditions'] = improved_conditions
            if not entry.get('log_level'):
                entry['log_level'] = event_log_level(entry.get('event', ''))
            entry['message_type'] = f"0x{message_type:X}"
            add(entry, (start, length), recovered=recovered)

        prev_end = 0
        for i, (start, end, length) in enumerate(spans):
            gap = buf[prev_end:start]
            if gap:
                marker_pos = header_destroyed(gap)
                if marker_pos is not None:
                    add(cls._marker_corrupted_entry(' (header destroyed)', marker_pos + 4, gap[marker_pos + 4:]), None)
                else:
                    # An entry whose 0xb2, or 0xb2 and length byte, the
                    # download stamp wiped: decoded when its length is known
                    # and it ends exactly at the next 0xb2. Any other gap is
                    # left unvisited, exactly like the normal walk already
                    # does for any resync gap.
                    wiped_length = cls.stamp_wiped_length(buf, prev_end, start)
                    if wiped_length is not None:
                        walk_entry(prev_end, wiped_length, recovered=True)
            prev_end = end

            # A 0xb2 followed directly by the marker is the surviving first
            # byte of an entry whose length, type and time the marker
            # overwrote. When the gap after it is recovered as that entry
            # (header destroyed, above), the 0xb2 is not an entry of its own:
            # it is skipped, and its entry number is left unused so the
            # entries after it keep theirs.
            if length == 0 and bytes(buf[start + 1:start + 5]) == cls.PAGE_MARKER:
                next_start = spans[i + 1][0] if i + 1 < len(spans) else n
                if header_destroyed(buf[end:next_start]) is not None:
                    entry_num += 1
                    continue

            walk_entry(start, length)

        return collected

    @classmethod
    def parse_entry(cls, log_data, address, unhandled, logger, timezone_offset=None, verbosity_level=1, log_type=None, gen3_text=False):
        """
        Parse an individual entry from a LogFile into a human readable form

        log_type (LogFile.log_type_mbb / log_type_bms / log_type_unknown,
        or None) routes the handful of type ids the classic MBB and BMS
        firmwares both use for unrelated events - currently 0x10/0x11 -
        to the right decoder. Omitting it keeps the pre-existing,
        BMS-decoder behavior. See _entry_parsers() and
        analysis/mbb_dispatch_fix.md.

        gen3_text=True (set by LogData for log_version REV3, the FST path)
        selects gen3_debug_message() for type 0xFD; legacy files never set it.
        """
        try:
            header = log_data[address]
        # IndexError: bytearray index out of range
        except IndexError:
            logger.warn("IndexError log_data[%r]: forcing header_bad", address)
            header = 0
        # correct header offset as needed to prevent errors
        header_bad = header != 0xb2
        while header_bad:
            address += 1
            try:
                header = log_data[address]
            except IndexError:
                # IndexError: bytearray index out of range
                logger.warn("IndexError log_data[%r]: forcing header_bad", address)
                header = 0
                header_bad = True
                break
            header_bad = header != 0xb2
        try:
            length = log_data[address + 1]
        # IndexError: bytearray index out of range
        except IndexError:
            length = 0

        unescaped_block = BinaryTools.unescape_block(log_data[address + 0x2:address + length])

        # Legacy BMS text line of shape A (legacy_bms_text_shape_a): the time
        # is bytes 1-3 and 5, the message starts at byte 6 and its level word
        # is the entry's log level.
        level_word = None
        if not gen3_text and log_type == LogFile.log_type_bms:
            level_word = cls.legacy_bms_text_shape_a(unescaped_block)
            if level_word:
                walk_raw = BinaryTools.unpack('uint32', unescaped_block, 0x01)
                unescaped_block = unescaped_block[:4] + unescaped_block[5:]

        message_type = cls.type_from_block(unescaped_block)
        message = unescaped_block[0x05:]

        parsers = cls._entry_parsers(log_type, gen3_text=gen3_text)
        entry_parser = parsers.get(message_type)
        try:
            if level_word:
                entry = cls.debug_message(message[len(level_word) + 1:])
                entry['log_level'] = level_word
            elif entry_parser:
                entry = entry_parser(message)
            else:
                entry = cls.unhandled_entry_format(message_type, message)
        except Exception as e:
            entry = cls.unhandled_entry_format(message_type, message)
            entry['event'] = 'Exception caught: ' + entry['event']
            unhandled += 1

        entry['time'] = cls.timestamp_from_event(unescaped_block, timezone_offset=timezone_offset)
        # Store original raw timestamp for comparison purposes
        entry['original_timestamp'] = BinaryTools.unpack('uint32', unescaped_block, 0x01)
        if level_word and walk_raw != entry['original_timestamp']:
            # Other entries are placed with the value read from bytes 1-4, as
            # before (Gen2.assign_legacy_times, _placement_raw). When byte 5
            # is 00 the two readings are the same and the entry is placed as
            # any other.
            entry['_placement_raw'] = walk_raw

        # Check if Gen2 parser already provided structured data (optimized path)
        has_structured_data = 'structured_data' in entry
        if not has_structured_data:
            # Apply improved message parsing for unoptimized entries
            improved_event, improved_conditions, json_data, has_json_data, was_modified, modification_type = improve_message_parsing(
                entry.get('event', ''), entry.get('conditions', ''), verbosity_level=verbosity_level, logger=logger)
            entry['event'] = improved_event  # Store the improved event
            entry['conditions'] = improved_conditions  # Store the improved conditions

        if not entry.get('log_level'):
            entry['log_level'] = event_log_level(entry.get('event', ''))

        # Always store the numeric message type ID
        entry['message_type'] = f"0x{message_type:X}"

        return length, entry, unhandled


class Gen3TelemetryFirmware:
    """The MBB firmware revision each 0x51 / 0x52 / 0x53 entry of one FST/Gen3
    file was written under, for the fields whose meaning changed between
    revisions (the ambient scale and the flag bit maps, see
    Gen2.telemetry_ambient and Gen2.telemetry_flag_map_is_shifted). The
    0x48 charger currents use it too (mA up to rev 15, A after, see
    Gen2.charger_current), and so do the 0x48 charger temperature (see
    Gen2.charger_temperature) and the 0x52/81 coldest temperature repeat
    (Gen2.TELEMETRY_COLDEST_REPEAT).

    The header revision is the one at download time. The file's 0x4E
    firmware-updated entries (payload 6 u16 previous revision, payload 8 u16
    new revision, from John Myers' (atomicdog) Gen3 log format datasheet)
    mark where it changed: an entry timestamped before an update was written
    under that update's previous revision. Timestamps, not file positions,
    order the entries, because the log is a ring buffer whose oldest entries
    can sit after newer ones in the file.

    It also records the earliest timestamp of an ambient reading that can
    only be C x 100 (raw value outside Gen2.TELEMETRY_AMBIENT_PLAIN_RANGE,
    scaled value plausible), and the timestamps of 0x4E updates to rev
    18-19, for the rev 20+ rule in Gen2.telemetry_ambient."""

    TELEMETRY_TYPES = {'0x51': 0x51, '0x52': 0x52, '0x53': 0x53}

    def __init__(self, header_rev, updates=(), first_x100_timestamp=None):
        self.header_rev = header_rev if isinstance(header_rev, int) else None
        # (timestamp, previous revision, new revision), newest first
        self.updates = sorted(((t, p, n) for t, p, n in updates if p != n), reverse=True)
        self.first_x100_timestamp = first_x100_timestamp
        self.plain_rev_update_times = [t for t, p, n in self.updates
                                       if n in Gen2.TELEMETRY_AMBIENT_PLAIN_REVS]

    def rev_at(self, timestamp):
        rev = self.header_rev
        for update_time, previous, _new in self.updates:
            if timestamp < update_time:
                rev = previous
        return rev

    def x100_seen_before(self, timestamp):
        first = self.first_x100_timestamp
        if first is None or first > timestamp:
            return False
        return not any(first <= t <= timestamp for t in self.plain_rev_update_times)

    @classmethod
    def _tag_offset(cls, message_type):
        return 35 if message_type == 0x51 else Gen2.TELEMETRY_TIERS[message_type][2]

    @classmethod
    def _decoded_telemetry(cls, payload):
        """(message_type, payload bytes) for an entry the 0x51 / 0x52 / 0x53
        decoder accepted, else None."""
        message_type = cls.TELEMETRY_TYPES.get(payload.get('message_type'))
        structured = payload.get('structured_data')
        if message_type is None or not structured or 'motor_controller_data_valid' not in structured:
            return None
        return message_type, bytearray.fromhex(structured['raw_hex'])

    @classmethod
    def _decoded_charger(cls, payload):
        """The payload bytes of a 0x48 entry charger_info accepted, rebuilt
        from its prefix fields and each record's raw_hex, else None. An entry
        with fields withheld for page-marker damage is left as it is."""
        structured = payload.get('structured_data')
        if payload.get('message_type') != '0x48' or not structured or 'chargers' not in structured \
                or structured.get('corrupted_fields') or payload.get('original_timestamp') is None:
            return None
        head = struct.pack('<IBB', structured['subsecond_us'], structured['sequence'], structured['marker'])
        return bytearray(head + b''.join(bytes.fromhex(c['raw_hex']) for c in structured['chargers']))

    @classmethod
    def _decoded_charging_state(cls, payload):
        """The payload bytes of a 0x49 entry charging_state accepted, else None."""
        structured = payload.get('structured_data')
        if payload.get('message_type') != '0x49' or not structured or 'charge_target_pct' not in structured \
                or payload.get('original_timestamp') is None:
            return None
        return bytearray.fromhex(structured['raw_hex'])

    @classmethod
    def from_entries(cls, header_rev, payloads):
        updates = []
        first_x100 = None
        low, high = Gen2.TELEMETRY_AMBIENT_PLAIN_RANGE
        plausible_low, plausible_high = Gen2.TELEMETRY_AMBIENT_PLAUSIBLE_C
        for payload in payloads:
            timestamp = payload.get('original_timestamp')
            if timestamp is None:
                continue
            structured = payload.get('structured_data') or {}
            if payload.get('message_type') == '0x4E' and payload.get('event') == 'Firmware Build Info' \
                    and 'raw_hex' in structured:
                x = bytes.fromhex(structured['raw_hex'])
                updates.append((timestamp, BinaryTools.unpack('uint16', x, 6), BinaryTools.unpack('uint16', x, 8)))
                continue
            decoded = cls._decoded_telemetry(payload)
            if decoded is None:
                continue
            message_type, x = decoded
            raw = Gen2.telemetry_temperature(x, cls._tag_offset(message_type) + 9, 32768)
            if raw is not None and not low <= raw <= high and plausible_low <= raw / 100.0 <= plausible_high:
                if first_x100 is None or timestamp < first_x100:
                    first_x100 = timestamp
        return cls(header_rev, updates, first_x100)

    @classmethod
    def redecode(cls, collected_entries, header_rev):
        """Decode the 0x48, 0x49 and 0x51 / 0x52 / 0x53 entries of
        collected_entries ((sort_timestamp, entry, entry_num) tuples from one
        file) again with the file's firmware context, replacing event,
        conditions and structured_data in place."""
        payloads = [entry for _sort, entry, _num in collected_entries]
        firmware = cls.from_entries(header_rev, payloads)
        for entry in payloads:
            charging = cls._decoded_charging_state(entry)
            if charging is not None:
                result = Gen2.charging_state(charging, firmware=firmware, timestamp=entry['original_timestamp'])
                entry['event'] = result['event']
                entry['conditions'] = result['conditions']
                entry['structured_data'] = result['structured_data']
                continue
            charger = cls._decoded_charger(entry)
            if charger is not None:
                result = Gen2.charger_info(charger, firmware=firmware, timestamp=entry['original_timestamp'])
                entry['event'] = result['event']
                entry['conditions'] = result['conditions']
                entry['structured_data'] = result['structured_data']
                continue
            decoded = cls._decoded_telemetry(entry)
            if decoded is None:
                continue
            message_type, x = decoded
            timestamp = entry['original_timestamp']
            if message_type == 0x51:
                result = Gen2.vehicle_state_telemetry(x, firmware=firmware, timestamp=timestamp)
            else:
                result = Gen2.vehicle_state_telemetry_tier(message_type, x, firmware=firmware, timestamp=timestamp)
            entry['event'] = result['event']
            entry['conditions'] = result['conditions']
            entry['structured_data'] = result['structured_data']
        return firmware


class Gen3:
    entry_data_fencepost = b'\x00\xb2'
    Entry = namedtuple('Gen3EntryType', ['event', 'time', 'conditions', 'uninterpreted', 'log_level', 'message_type'])

    @classmethod
    def timestamp_is_valid(cls, event_timestamp: datetime):
        epoch = event_timestamp.timestamp()
        return Gen2.CLOCK_MIN <= epoch <= Gen2.clock_max()

    @classmethod
    def payload_to_entry(cls, entry_payload: bytearray, hex_on_error=False, logger=None, verbosity_level=1) -> Entry:
        timestamp_bytes = list(entry_payload[0:4])
        timestamp_int = int.from_bytes(timestamp_bytes, byteorder='big', signed=False)
        event_timestamp = datetime.fromtimestamp(timestamp_int)
        if not cls.timestamp_is_valid(event_timestamp) and logger:
            logger.warning('Timestamp out of normal range: {}'.format(
                event_timestamp.strftime(ZERO_TIME_FORMAT)))
        # event_counter = BinaryTools.unpack('int16', entry_payload, 4)
        payload_string = BinaryTools.unpack_str(entry_payload, 7, len(entry_payload) - 7).strip()
        event_message = payload_string
        event_conditions = ''
        conditions = OrderedDict()
        conditions_str = ''
        data_payload = None
        try:
            data_fencepost = entry_payload.index(cls.entry_data_fencepost)
            data_payload = entry_payload[data_fencepost + 2:]
        except ValueError:
            pass
        # Clean up the payload string first to remove problematic characters for CSV
        if payload_string:
            payload_string = payload_string.replace('\t', ' ').replace('\n', ' ').replace('\r', ' ')
            payload_string = ''.join(c for c in payload_string if c.isprintable() or c.isspace()).strip()

        if len(payload_string) < 2:
            if hex_on_error:
                event_message = f"Unknown - {display_bytes_hex(entry_payload)}"
            else:
                event_message = "Unknown"
                # conditions_str = 'Payload: ' + display_bytes_hex(entry_payload)
        elif '. ' in payload_string:
            sentences = payload_string.split(sep='. ')
            event_conditions = sentences[-1]
            event_message = '. '.join(sentences[:-1]) if len(sentences) > 2 else sentences[0]
        elif payload_string.startswith('I_('):
            match = re.match(r'(I_)\((.*)\)(.*)', payload_string)
            if match:
                event_message = 'Current'
                key_prefix = match.group(1)
                event_conditions = match.group(2)
                value_suffix = match.group(3)
                kv_parts = event_conditions.split(', ')
                for list_part in kv_parts:
                    if ': ' in list_part:
                        [k, v] = list_part.split(': ', maxsplit=1)
                        conditions[key_prefix + k] = v + value_suffix
                event_conditions = ''
        elif ': ' in payload_string:
            [event_message, event_conditions] = payload_string.split(': ', maxsplit=1)
        elif ' = ' in payload_string:
            [event_message, event_conditions] = payload_string.split(' = ', maxsplit=1)
        elif ' from ' in payload_string and ' to ' in payload_string:
            [event_message, event_conditions] = payload_string.split(' from ', maxsplit=1)
            match = re.match(r'(.*) to (.*)', event_conditions)
            if match:
                conditions['from'] = match.group(1)
                conditions['to'] = match.group(2)
                event_conditions = ''
        else:
            match = re.match(r'([^()]+) \(([^()]+)\)', payload_string)
            if match:
                event_message = match.group(1)
                event_conditions = match.group(2)
        if event_conditions.startswith('V_('):
            match = re.match(r'(V_)\((.*)\)(.*)', event_conditions)
            if match:
                key_prefix = match.group(1)
                event_conditions = match.group(2)
                value_suffix = match.group(3).rstrip(',')
                kv_parts = event_conditions.split(', ')
                for list_part in kv_parts:
                    if ': ' in list_part:
                        [k, v] = list_part.split(': ', maxsplit=1)
                        conditions[key_prefix + k] = v + value_suffix
        elif 'Old: ' in event_conditions and 'New: ' in event_conditions:
            matches = re.search('Old: (0x[0-9a-fA-F]+) New: (0x[0-9a-fA-F]+)', event_conditions)
            if matches:
                old = matches.group(1)
                old_int = int(old, 16)
                old_bits = '{0:b}'.format(old_int)
                new = matches.group(2)
                new_int = int(new, 16)
                new_bits = '{0:b}'.format(new_int)
                if len(new_bits) != len(old_bits):
                    max_len = max(len(new_bits), len(old_bits))
                    bitwise_format = '{0:0' + str(max_len) + 'b}'
                    new_bits = bitwise_format.format(new_int)
                    old_bits = bitwise_format.format(old_int)
                conditions['old'] = old_bits
                conditions['new'] = new_bits
        elif ', ' in event_conditions:
            list_parts = [x.strip() for x in event_conditions.split(', ')]
            for list_part in list_parts:
                if ': ' in list_part:
                    [k, v] = list_part.split(': ', maxsplit=1)
                else:
                    list_part_words = list_part.split(' ')
                    if len(list_part_words) == 2:
                        [k, v] = list_part_words
                    else:
                        k = list_part
                        v = ''
                conditions[k] = v
        if len(conditions) > 0:
            for k, v in conditions.items():
                if conditions_str:
                    conditions_str += ', '
                conditions_str += (k + ': ' + v) if k and v else k or v
        elif event_conditions:
            conditions_str = event_conditions
        # Apply improved message parsing and determine log level
        improved_event, improved_conditions, json_data, has_json_data, was_modified, modification_type = improve_message_parsing(event_message, conditions_str, verbosity_level=verbosity_level, logger=logger)
        log_level = event_log_level(improved_event)
        # Gen3 entries don't have numeric message types, so use "gen3" as identifier
        message_type = "gen3"

        return cls.Entry(improved_event, event_timestamp, improved_conditions,
                         display_bytes_hex(data_payload) if data_payload else '', log_level, message_type)


REV0 = 0
REV1 = 1
REV2 = 2
REV3 = 3  # Ring buffer format (2024+ firmware)
# The model field of the classic REV0 (0x27f) and REV1 (0x26C) header block:
# 16 bytes, the model text then zero padding. Values seen run up to 5
# characters (DSRBF, FXE11, FXS11); see analysis/legacy_mbb_header_fields.md.
CLASSIC_MODEL_FIELD_LENGTH = 16
REV_UNKNOWN = -1  # No legacy VIN offset validated and no ring-buffer marker found;
                  # distinct from REV0 so these files aren't silently counted as
                  # successfully-identified REV0 logs. Sorts before REV0-REV3 but
                  # still satisfies `< REV2`, so entry-walking behavior for these
                  # files is unchanged (see get_entries_and_counts).


class LogData(object):
    # REV1 MBB header: the constant byte before the board revision (0x268)
    REV1_BOARD_REV_LEAD = 0xa4
    """
    :type log_version: int
    :type header_info: Dict[str, str]
    :type entries_count: Optional[int]
    :type entries: List[str]
    :type timezone_offset: int
    """

    def __init__(self, log_file: LogFile, timezone_offset=None, verbosity_level=1):
        self.log_file = log_file
        self.timezone_offset = timezone_offset
        self.verbosity_level = verbosity_level
        self.log_version, self.header_info = self.get_version_and_header(log_file)
        self.entries_count, self.entries = self.get_entries_and_counts(log_file)

        # Eager processing: process entries immediately and cache results
        self._processed_entries = None
        self._processing_complete = False
        self._process_entries_eagerly()

    # A file is not a Zero log when nothing identifies it as one (no board
    # type, no platform, no VIN) and its entries are mostly noise: at least
    # this share of them unknown entry types, and at least this share with an
    # impossible date. Measured on every file of the logs collection: the
    # non-Zero files (archives, images, other vendors' firmware) score 0.51 to
    # 0.83 on both, real logs at most 0.29 and 0.14.
    NOT_A_LOG_MIN_SHARE = 0.4

    def require_zero_log(self):
        """Raise UnreadableLogError when the decoded file is not a Zero log
        (see NOT_A_LOG_MIN_SHARE)."""
        if self.log_file.log_type != LogFile.log_type_unknown:
            return
        if (getattr(self, 'header_json_fields', None) or {}).get('platform') is not None \
                or getattr(self, 'vin_source', None) is not None:
            return
        entries = self._get_processed_entries() or []
        n = len(entries)
        if not n:
            return
        unknown = sum(1 for e in entries if str(e.event).startswith(('Unknown Type', 'BMS Unknown Type')))
        invalid = sum(1 for e in entries if e.time_source == 'invalid')
        if unknown >= self.NOT_A_LOG_MIN_SHARE * n and invalid >= self.NOT_A_LOG_MIN_SHARE * n:
            raise UnreadableLogError(
                'Cannot decode %s: not a Zero log (no board type, platform or VIN, and %d of its %d '
                'entries are unknown types with %d impossible dates)'
                % (os.path.basename(self.log_file.file_path), unknown, n, invalid))

    def _process_entries_eagerly(self):
        """Process all entries immediately after LogData creation and cache results."""
        if self._processing_complete:
            return  # Early return for subsequent calls

        try:
            logger = logger_for_input(self.log_file.file_path)
            self._processed_entries = self._collect_and_process_entries(
                logger=logger,
                verbosity_level=self.verbosity_level
            )
            self._processing_complete = True
        except Exception as e:
            # Fall back to lazy processing if eager processing fails
            logger_for_input(self.log_file.file_path).warning(f"Eager processing failed: {e}, falling back to lazy processing")
            self._processed_entries = None
            self._processing_complete = False

    def _get_processed_entries(self, start_time=None, end_time=None):
        """Get cached processed entries with optional time filtering."""
        # Ensure processing is complete
        if not self._processing_complete:
            self._process_entries_eagerly()

        if self._processed_entries is None:
            # Fallback to lazy processing
            logger = logger_for_input(self.log_file.file_path)
            return self._collect_and_process_entries(logger, start_time, end_time, self.verbosity_level)

        # Apply time filtering if needed
        if start_time or end_time:
            return self._filter_processed_entries(self._processed_entries, start_time, end_time)

        return self._processed_entries

    def _filter_processed_entries(self, entries, start_time, end_time):
        """Filter processed entries by time range."""
        if not start_time and not end_time:
            return entries

        filtered_entries = []
        for entry in entries:
            # Use sort_timestamp for filtering if available
            entry_time = entry.sort_timestamp if entry.sort_timestamp and entry.sort_timestamp > 0 else None

            # Skip entries with invalid timestamps
            if entry_time is None:
                continue

            # Apply start time filter
            if start_time and entry_time < start_time:
                continue

            # Apply end time filter
            if end_time and entry_time > end_time:
                continue

            filtered_entries.append(entry)

        return filtered_entries

    def _parse_entry_timestamp(self, time_str: str) -> datetime:
        """Parse entry timestamp string into datetime object."""
        if time_str.isdigit():
            # Invalid/zero timestamp - return epoch
            return datetime.fromtimestamp(0)

        try:
            # Try new ISO format first
            try:
                return datetime.strptime(time_str, ZERO_TIME_FORMAT)
            except ValueError:
                # Fall back to old format for compatibility
                return datetime.strptime(time_str, '%m/%d/%Y %H:%M:%S')
        except ValueError:
            # If all parsing fails, return epoch
            return datetime.fromtimestamp(0)

    def _collect_and_process_entries(self, logger=None, start_time=None, end_time=None, verbosity_level=None):
        """
        Centralized method to collect, parse, filter, and sort all log entries.
        Returns a list of ProcessedLogEntry objects ready for output formatting.
        """
        if not logger:
            logger = logger_for_input(self.log_file.file_path)

        # Use instance verbosity level if not provided
        if verbosity_level is None:
            verbosity_level = getattr(self, 'verbosity_level', 1)

        processed_entries = []

        # The dispatch-relevant type: the file's own log_type, upgraded
        # to MBB when log_type's own filename/magic-string detection
        # landed on Unknown Type but a real, checksum-valid VIN at a
        # known classic offset proves the content is classic MBB anyway
        # (LogFile.has_classic_vin - see analysis/mbb_dispatch_fix.md).
        # Never downgrades a definite BMS or MBB call; only fills the
        # Unknown Type gap where a stronger, independent structural
        # signal already exists.
        dispatch_log_type = self.log_file.log_type
        if dispatch_log_type == LogFile.log_type_unknown and self.log_file.has_classic_vin:
            dispatch_log_type = LogFile.log_type_mbb

        if self.log_version < REV2 or self.log_version == REV3:
            # Handle REV0/REV1/REV3 formats - collect and sort entries
            collected_entries = []
            entry_spans = []
            read_pos = 0

            if self.log_version == REV3 and Gen2.is_paged_bms_format(self.entries):
                # The FST/Gen3 BMS page format - see
                # analysis/fst_page_aware_walker.md. A dedicated walker,
                # not the loop below: the marker this format carries at
                # every 128-byte page destroys some entries' 0xb2 header
                # entirely, which the normal resync-based loop (bounded by
                # a fixed entries_count budget, and blind to anything that
                # doesn't start with 0xb2) can never make visible no
                # matter how that loop is tuned.
                collected_entries = Gen2.collect_paged_bms_entries(
                    self.entries, logger, timezone_offset=self.timezone_offset,
                    verbosity_level=verbosity_level, log_type=dispatch_log_type,
                    gen3_text=True, entry_spans=entry_spans)
            elif hasattr(self, 'entries_count'):
                legacy_bms_text = self.log_version != REV3 and dispatch_log_type == LogFile.log_type_bms
                for entry_num in range(self.entries_count):
                    try:
                        (length, entry_payload, unhandled) = Gen2.parse_entry(self.entries, read_pos,
                                                                              0,  # unhandled counter
                                                                              timezone_offset=self.timezone_offset,
                                                                              logger=logger, verbosity_level=verbosity_level,
                                                                              log_type=dispatch_log_type,
                                                                              gen3_text=(self.log_version == REV3))

                        # Times are assigned for the whole log afterwards
                        # (Gen2.assign_legacy_times): a single entry's raw value
                        # is not enough to know its time of day.
                        sort_timestamp = 0
                        collected_entries.append((sort_timestamp, entry_payload, entry_num))
                        # `.find` searches the buffer in place, without copying it.
                        _sync = self.entries.find(b'\xb2', read_pos)
                        # parse_entry read the entry at this same first 0xb2
                        entry_spans.append((_sync, length) if _sync >= 0 else None)
                        if _sync < 0:
                            break
                        # A legacy BMS text line one byte shorter than its
                        # length byte (Gen2.legacy_bms_text_shape_b): the
                        # entry ends before its last counted byte, which is
                        # the 0xb2 of a whole entry the walk would otherwise
                        # step over. Decode both. The walk resumes where it
                        # would have, and the entry it recovers takes a number
                        # after the walk's last (numbered after the loop), so
                        # every other entry keeps its number.
                        if legacy_bms_text and length > 0:
                            next_length = Gen2.legacy_bms_text_shape_b(self.entries, _sync, length)
                            recovered = None
                            if next_length is not None:
                                try:
                                    short = Gen2.legacy_bms_text_one_short(self.entries, _sync, length)
                                    (_, recovered, _) = Gen2.parse_entry(
                                        self.entries, _sync + length - 1, 0, timezone_offset=self.timezone_offset,
                                        logger=logger, verbosity_level=verbosity_level, log_type=dispatch_log_type)
                                except Exception:
                                    recovered = None
                            if recovered is not None:
                                # Other entries are placed as before: the short
                                # entry with the value the walk read, the
                                # recovered one not at all (_placement_raw)
                                short['_placement_raw'] = entry_payload.get('_placement_raw', entry_payload.get('original_timestamp'))
                                recovered['_placement_raw'] = None
                                recovered['_numbered_after_walk'] = True
                                collected_entries[-1] = (sort_timestamp, short, entry_num)
                                entry_spans[-1] = (_sync, length - 1)
                                collected_entries.append((0, recovered, None))
                                entry_spans.append((_sync + length - 1, next_length))
                        if length > 0:
                            read_pos = _sync + length
                        else:
                            # A delimiter with a zero length byte; step past it
                            # so the walk cannot freeze here. When no further
                            # 0xb2 exists anywhere in the buffer (_next == -1,
                            # a file's own trailing zero-length entry), advance
                            # from _sync (this entry's own just-found position),
                            # not the stale pre-call read_pos: falling back to
                            # read_pos + 1 here made the walk creep forward one
                            # byte per loop iteration while re-finding and
                            # re-emitting this same entry every time, spending
                            # the whole entries_count budget on duplicates of it
                            # (analysis/marker_masking_and_duplicate_entries.md).
                            _next = self.entries.find(b'\xb2', _sync + 1)
                            read_pos = _next if _next > read_pos else _sync + 1
                    except UnescapeError as e:
                        # A damaged entry holding a 0xfe 0x00 pair. Skip this one
                        # entry and continue at the next one, the same step the
                        # walk takes after a decoded entry. The paged BMS walker
                        # skips such an entry the same way.
                        # BMS logs still end the walk here: in classic BMS logs
                        # that hold this pair, records past the damaged entry are
                        # frequently misframed.
                        if dispatch_log_type == LogFile.log_type_bms:
                            logger.warning(f'Error parsing entry {entry_num}: {e}')
                            break
                        _sync = self.entries.find(b'\xb2', read_pos)
                        logger.warning(f'Skipping entry {entry_num} at {_sync}: {e}')
                        read_pos = _sync + self.entries[_sync + 1]
                    except Exception as e:
                        logger.warning(f'Error parsing entry {entry_num}: {e}')
                        break

            # Entries recovered from a legacy BMS text line one byte short
            # take the numbers after the walk's last entry, in log order.
            if any(num is None for _, _, num in collected_entries):
                next_num = 1 + max((num for _, _, num in collected_entries if num is not None), default=-1)
                for k, (ts, payload, num) in enumerate(collected_entries):
                    if num is None:
                        collected_entries[k] = (ts, payload, next_num)
                        next_num += 1

            # A walked "entry" whose bytes after the 0xb2 and its length byte
            # (type, time and payload) are all 0xff is erased flash, not an entry: drop it
            # (Gen2.is_erased_span). The other entries keep their numbers.
            if len(entry_spans) == len(collected_entries):
                kept = [k for k, span in enumerate(entry_spans) if not Gen2.is_erased_span(self.entries, span)]
                if len(kept) != len(collected_entries):
                    collected_entries = [collected_entries[k] for k in kept]
                    entry_spans = [entry_spans[k] for k in kept]

            # Each entry's bytes as stored, for a merge of several files
            if len(entry_spans) == len(collected_entries):
                for (_ts, payload, _num), span in zip(collected_entries, entry_spans):
                    if span is not None:
                        payload['_raw'] = bytes(self.entries[span[0]:span[0] + span[1]])

            # Early FST/Gen3 BMS logs that store their pages many times over:
            # fields read from another page's bytes are withheld
            # (Gen2.withhold_spliced_fields)
            if self.log_version == REV3 and dispatch_log_type == LogFile.log_type_bms \
                    and Gen2.is_fst_platform_file(self.log_file.raw()) \
                    and not Gen2.is_paged_bms_format(self.entries) \
                    and len(entry_spans) == len(collected_entries) \
                    and Gen2.is_repeated_page_layout(self.entries):
                Gen2.withhold_spliced_fields(self.entries, collected_entries, entry_spans,
                                             Gen2._entry_parsers(dispatch_log_type, gen3_text=True))

            # Cell telemetry records that show values no reading can have:
            # every value withheld (Gen2.withhold_damaged_cell_telemetry)
            Gen2.withhold_damaged_cell_telemetry(collected_entries)
            # bms_faults fields whose unwritten bytes hold other bytes:
            # withheld (Gen2.withhold_unwritten_faults)
            Gen2.withhold_unwritten_faults(collected_entries)
            # pack_io_control_flags bits by the datasheet's names for the
            # header's BMS firmware (Gen2.decode_pack_io_control_flags), on
            # every log that holds such records, whatever its detected type.
            # A header revision of 0 is replaced by the one its firmware
            # package names (Gen2.bms_map_revision); the header's own
            # revision is shown as read.
            Gen2.decode_pack_io_control_flags(
                collected_entries, self.header_info.get('Firmware part'),
                Gen2.bms_map_revision(self.log_file.raw(), self.header_info.get('Firmware part'),
                                      self.header_info.get('Firmware rev.'), self.header_info.get('Firmware build')))
            # bms_faults bit 7, named by the header's BMS firmware family
            # (Gen2.name_bms_fault_bit_7)
            Gen2.name_bms_fault_bit_7(collected_entries, self.header_info.get('Firmware part'))

            # FST/Gen3 MBB telemetry: some fields depend on the firmware
            # revision each entry was written under, which needs the whole
            # file (header revision, 0x4E updates), so those entries are
            # decoded again once the walk is done. Not for BMS files, whose
            # header revision is a BMS firmware revision.
            if self.log_version == REV3 and dispatch_log_type != LogFile.log_type_bms \
                    and not Gen2.is_paged_bms_format(self.entries):
                Gen3TelemetryFirmware.redecode(collected_entries, self.header_info.get('Firmware rev.'))

            # Assign times per power cycle (replaces the old linear interpolation
            # by entry number, which ran across power cycles)
            # A clock value before the bike's VIN model year minus 2 is not a
            # date (Gen2.vin_clock_floor); the VIN is the one settle_vin chose.
            clock_floor = None
            if getattr(self, 'vin_source', None) in ('header', 'filename'):
                clock_floor = Gen2.vin_clock_floor(self.header_info.get('VIN'))
            # FST/Gen3 BMS page format: clock values whose top bytes the page
            # marker overwrote are rebuilt from their neighbours (Gen2.rebuild_marker_clock)
            marker_clock = None
            if self.log_version == REV3 and Gen2.is_paged_bms_format(self.entries) \
                    and len(entry_spans) == len(collected_entries):
                marker_clock = {}
                for k, ((_ts, payload, _num), span) in enumerate(zip(collected_entries, entry_spans)):
                    low = Gen2.marker_clock_low_bits(self.entries, span, payload.get('original_timestamp'))
                    if low is not None:
                        marker_clock[k] = low
            # Entries dropped below (copies of earlier ones, page-end splices) take no part in the spike test
            spike_skip = None
            if self.log_version == REV3 and Gen2.is_fst_platform_file(self.log_file.raw()) \
                    and len(entry_spans) == len(collected_entries):
                spike_skip = Gen2.duplicate_entry_indices(self.entries, collected_entries, entry_spans)
                if dispatch_log_type == LogFile.log_type_bms \
                        and not Gen2.is_paged_bms_format(self.entries) \
                        and Gen2.is_repeated_page_layout(self.entries):
                    spike_skip |= set(Gen2.page_end_splices(self.entries, entry_spans))
            collected_entries = Gen2.assign_legacy_times(collected_entries, self.timezone_offset,
                                                         clock_floor=clock_floor, marker_clock=marker_clock,
                                                         spike_skip=spike_skip)
            Gen2.label_time_notes(collected_entries)

            # FST/Gen3 only: drop entries whose bytes repeat an earlier entry
            # (Gen2.find_duplicate_entries). log_version REV3 also covers
            # legacy-platform ring-buffer files, so the file must also start
            # with the FST/Gen3 system information entry (Gen2.is_fst_platform_file).
            # Legacy files are left as read. Runs after the time assignment,
            # so the entries that remain keep the times they had with the
            # copies present.
            if self.log_version == REV3 and Gen2.is_fst_platform_file(self.log_file.raw()) \
                    and len(entry_spans) == len(collected_entries):
                # In a repeated-page layout file, an entry whose 0xb2 and
                # length byte end a page that the next page repeats is not an
                # entry (Gen2.page_end_splices): dropped with the copies,
                # its number left unused so the entries after it keep theirs.
                splices = set()
                if dispatch_log_type == LogFile.log_type_bms \
                        and not Gen2.is_paged_bms_format(self.entries) \
                        and Gen2.is_repeated_page_layout(self.entries):
                    splices = {id(collected_entries[i][1]) for i in Gen2.page_end_splices(self.entries, entry_spans)}
                collected_entries = Gen2.drop_duplicate_entries(self.entries, collected_entries, entry_spans)
                if splices:
                    collected_entries = [c for c in collected_entries if id(c[1]) not in splices]

            # Entries recovered and numbered after the walk's last name the entry they follow
            Gen2.name_followed_entries(collected_entries)

            # Apply time filtering if specified
            if start_time or end_time:
                collected_entries = self._filter_collected_entries(collected_entries, start_time, end_time)
                logger.info(f"Filtered to {len(collected_entries)} entries based on time range")

            # Newest first. Real times sort by time, ties in log order as before.
            # Entries with no time of day sit just after the nearest earlier dated
            # entry (or first, if none), in reverse log order so the newest is first.
            def _order(x):
                anchor, dated, idx = x[1]['_order']
                return (-anchor, 1, idx) if dated else (-anchor, 0, -idx)
            collected_entries.sort(key=_order)

            # Process sorted entries into ProcessedLogEntry objects
            for line_num, (sort_timestamp, entry_payload, original_entry_num) in enumerate(collected_entries):
                message = entry_payload.get('event', '')
                conditions = entry_payload.get('conditions', '')
                log_level = entry_payload.get('log_level', 'INFO')

                # Check if message has already been processed by Gen2/Gen3 parsers
                existing_message_type = entry_payload.get('message_type')
                structured_data = entry_payload.get('structured_data')
                has_json_data = structured_data is not None

                # Message was already processed by Gen2/Gen3 parser - use as-is
                improved_message = message
                improved_conditions = conditions
                message_type = existing_message_type

                processed_entry = ProcessedLogEntry(
                    entry_number=original_entry_num + 1,
                    timestamp=entry_payload.get('time', ''),
                    sort_timestamp=sort_timestamp if sort_timestamp > 0 else None,
                    log_level=log_level,
                    event=improved_message,
                    conditions=improved_conditions if improved_conditions else "",
                    uninterpreted="",
                    structured_data=structured_data,
                    has_structured_data=has_json_data,
                    message_type=message_type,
                    original_timestamp=str(entry_payload.get('original_timestamp', '')),
                    text_restored=bool(entry_payload.get('text_restored')),
                    restored_spans=entry_payload.get('restored_spans'),
                    restoration_kind=entry_payload.get('restoration_kind'),
                    restoration_reading=entry_payload.get('restoration_reading'),
                    template_id=entry_payload.get('template_id'),
                    event_as_read=entry_payload.get('event_as_read'),
                    event_has_newline=bool(entry_payload.get('event_has_newline')),
                    raw_timestamp=entry_payload.get('raw_timestamp'),
                    uptime_s=entry_payload.get('uptime_s'),
                    time_source=entry_payload.get('time_source'),
                    time_repair=entry_payload.get('time_repair'),
                    frame_repair=entry_payload.get('frame_repair'),
                    follows_entry_number=entry_payload.get('follows_entry_number'),
                    time_note=entry_payload.get('time_note'),
                    raw_bytes=entry_payload.get('_raw'),
                    log_index=entry_payload['_order'][2],
                    order_key=entry_payload['_order']
                )
                processed_entries.append(processed_entry)

        else:
            # Handle REV2 (Gen3) format
            for line, entry_payload in enumerate(self.entries):
                try:
                    entry = Gen3.payload_to_entry(entry_payload, logger=logger, verbosity_level=verbosity_level)

                    # Gen3 parser already processed the message - use the results directly
                    improved_event = entry.event
                    improved_conditions = entry.conditions
                    log_level = entry.log_level
                    message_type = entry.message_type if entry.message_type else "unchanged"

                    # Parse structured data if available
                    structured_data = None
                    has_json_data = False
                    if improved_conditions and improved_conditions.startswith('{'):
                        try:
                            structured_data = json.loads(improved_conditions)
                            improved_conditions = None  # Remove redundant text version
                            has_json_data = True
                        except json.JSONDecodeError:
                            pass  # Keep as text if JSON parsing fails

                    processed_entry = ProcessedLogEntry(
                        entry_number=line + 1,
                        timestamp=entry.time.strftime(ZERO_TIME_FORMAT),
                        sort_timestamp=entry.time.timestamp(),
                        log_level=log_level,
                        event=improved_event,
                        conditions=improved_conditions if improved_conditions else "",
                        uninterpreted=entry.uninterpreted if entry.uninterpreted else "",
                        structured_data=structured_data,
                        has_structured_data=has_json_data,
                        message_type=message_type,
                        original_timestamp=str(int(entry.time.timestamp())),  # Use timestamp as original for Gen3
                        raw_timestamp=int(entry.time.timestamp()),
                        time_source='clock',
                        raw_bytes=bytes(entry_payload) if isinstance(entry_payload, (bytes, bytearray)) else None,
                        log_index=line,
                        order_key=(-float(line), True, line)
                    )
                    processed_entries.append(processed_entry)
                except Exception as e:
                    logger.warning(f'Error processing entry {line}: {e}')

        return processed_entries

    def _filter_collected_entries(self, collected_entries, start_time=None, end_time=None):
        """Filter collected entries by time range."""
        if not start_time and not end_time:
            return collected_entries

        filtered_entries = []
        for sort_timestamp, entry_payload, entry_num in collected_entries:
            # Parse entry timestamp
            time_str = entry_payload.get('time', '0')
            entry_time = self._parse_entry_timestamp(time_str)

            # Entries with no date (uptime only, invalid, or no stored time)
            # cannot be compared with the range and are kept
            if entry_payload.get('time_source') not in ('clock', 'backfilled'):
                filtered_entries.append((sort_timestamp, entry_payload, entry_num))
                continue

            # Apply timezone to entry timestamp for comparison
            try:
                # Try to import timezone utilities
                try:
                    from src.zero_log_parser.utils import apply_timezone_to_datetime
                    entry_time_tz = apply_timezone_to_datetime(entry_time, None)  # Use system timezone
                except ImportError:
                    # Fallback - assume local timezone
                    entry_time_tz = entry_time.replace(tzinfo=timezone.utc).astimezone()
            except:
                # Last fallback - use naive datetime
                entry_time_tz = entry_time

            # Apply filters
            if start_time and entry_time_tz < start_time:
                continue
            if end_time and entry_time_tz > end_time:
                continue

            filtered_entries.append((sort_timestamp, entry_payload, entry_num))

        return filtered_entries

    def _filter_gen3_entries(self, collected_gen3_entries, start_time=None, end_time=None):
        """Filter Gen3 entries by time range."""
        if not start_time and not end_time:
            return collected_gen3_entries

        filtered_entries = []
        for timestamp, entry, line in collected_gen3_entries:
            # Convert timestamp to datetime object
            entry_time = datetime.fromtimestamp(timestamp)

            # Apply timezone for comparison
            try:
                # Try to import timezone utilities
                try:
                    from src.zero_log_parser.utils import apply_timezone_to_datetime
                    entry_time_tz = apply_timezone_to_datetime(entry_time, None)  # Use system timezone
                except ImportError:
                    # Fallback - assume local timezone
                    entry_time_tz = entry_time.replace(tzinfo=timezone.utc).astimezone()
            except:
                # Last fallback - use naive datetime
                entry_time_tz = entry_time

            # Apply filters
            if start_time and entry_time_tz < start_time:
                continue
            if end_time and entry_time_tz > end_time:
                continue

            filtered_entries.append((timestamp, entry, line))

        return filtered_entries

    def get_version_and_header(self, log: LogFile):
        logger = logger_for_input(self.log_file.file_path)
        sys_info = OrderedDict()
        log_version = REV0
        header_vin = None   # a VIN read from the file's own header, if any
        # JSON log_info values decoded here that the text header block has no
        # line for; emit_json_decoding copies them into log_info as given
        self.header_json_fields = OrderedDict()
        # True once a legacy-platform header layout is identified (classic
        # MBB with a valid VIN, classic BMS with a known layout, or a
        # ring-buffer file); used with the classic magic for log_info.platform
        legacy_header = False
        # True when the classic MBB header block is found away from its
        # standard offsets (find_shifted_classic_header)
        self.shifted_classic_header = False
        if len(sys_info) == 0 and (self.log_file.is_mbb() or self.log_file.is_unknown()):
            # Ring buffer format (2024+ firmware) files start directly with log
            # entries, so byte 0 == 0xb2 is a high-confidence, unconditional
            # signal on its own (no legacy-format file can match it: byte 0 of
            # a legacy file is always 'M' or 'B', the start of its "MBB\0"/
            # "BMS\0" magic). Check that first and independently of everything
            # else below.
            #
            # The \xa1\xa1\xa1\xa1-anywhere fallback below is NOT unconditional
            # like that: classic REV0/REV1 files are also almost always exactly
            # 262144 bytes, and they carry their own unrelated \xa1\xa1\xa1\xa1
            # fencepost near their own header (~offset 0x26, for their "first
            # run date" field), which index_of_sequence finds just as readily
            # as a genuine late-file ring-buffer marker. So try the classic
            # legacy layout FIRST here: a validated VIN at one of its three
            # known, narrow offsets is a much sharper positive signal than "a
            # 262144-byte file that contains this 4-byte sequence somewhere",
            # and only fall through to the ring-buffer fallback if none of the
            # three legacy offsets produce a VIN at all.
            #
            # Kept lazy (only called from inside the `and` chain below, never
            # for a raw()[0] == 0xb2 file) so a short ring-buffer file isn't
            # forced through 0x240/0x252/0x029 reads it may be too small for -
            # those offsets are only ever meaningful, and only ever safe to
            # read, on the classic 262144-byte layout this fallback targets.
            def _legacy_vin_present():
                v0 = log.unpack_str(0x240, count=17)  # v0 (Gen2)
                v1 = log.unpack_str(0x252, count=17)  # v1 (Gen2 2019+)
                v2 = log.unpack_str(0x029, count=17, encoding='latin_1')  # v2 (Gen3)
                return is_vin(v0) or is_vin(v1) or is_vin(v2)

            if log.raw()[0] == 0xb2 or (len(log.raw()) == 0x40000
                                         and log.index_of_sequence(b'\xa1\xa1\xa1\xa1')
                                         and not _legacy_vin_present()):
                # Ring buffer format detected
                log_version = REV3  # New revision for ring buffer format
                legacy_header = True

                # Gen3 header fields: offsets from PR #17 (AtomicDog),
                # confirmed against 418 real Gen3/FST files in
                # analysis/atomicdog_gen3_test.md. VIN sits at 0x29 in 97%
                # of files and one byte later, at 0x2A, in a further 2.6%
                # - that report found no clean formula predicting which, so
                # both are tried in offset order rather than trusting one.
                # Model/Board id/Firmware rev./Firmware build all shift by
                # the same amount as VIN when it shifts (confirmed directly
                # for this implementation, not assumed - see
                # analysis/gen3_header_decode.md Task 0). Falls back to the
                # filename VIN exactly as before if neither offset
                # validates, so the one known file with no recoverable
                # header VIN at all (a 644-byte malformed capture) is
                # unaffected.
                gen3_vin = None
                gen3_vin_offset = None
                for candidate_offset in (0x29, 0x2A):
                    try:
                        candidate = log.unpack_str(candidate_offset, count=17)
                    except Exception:
                        continue
                    if is_valid_vin_checksum(candidate):
                        gen3_vin = candidate.upper()
                        gen3_vin_offset = candidate_offset
                        break

                # The VIN shown is settled at the end of this method (header,
                # else a check-digit-valid file name VIN, else Unknown).
                header_vin = gen3_vin
                sys_info['VIN'] = gen3_vin or 'Unknown'

                # Look for serial number - it's located 0x302 bytes after first run date header
                serial_found = False
                first_run_idx = log.index_of_sequence(b'\xa1\xa1\xa1\xa1')
                if first_run_idx:
                    serial_offset = first_run_idx + 0x302
                    try:
                        if serial_offset + 15 < len(log.raw()):
                            potential_serial = log.unpack_str(serial_offset, count=15).strip('\x00')
                            if potential_serial and len(potential_serial) >= 8 and potential_serial.isalnum():
                                sys_info['Serial number'] = potential_serial
                                serial_found = True
                    except:
                        pass

                # Fallback: search near section headers if pattern-based approach didn't work
                if not serial_found:
                    for search_offset in [0x3bd10, 0x3bd00, 0x3bd20]:
                        try:
                            if search_offset + 15 < len(log.raw()):
                                potential_serial = log.unpack_str(search_offset, count=15).strip('\x00')
                                if potential_serial and len(potential_serial) >= 8 and potential_serial.isalnum():
                                    sys_info['Serial number'] = potential_serial
                                    serial_found = True
                                    break
                        except:
                            pass

                if not serial_found:
                    sys_info['Serial number'] = 'Unknown'

                # Look for first run date
                first_run_idx = log.index_of_sequence(b'\xa1\xa1\xa1\xa1')
                if first_run_idx:
                    try:
                        sys_info['Initial date'] = log.unpack_str(first_run_idx + 4, count=20).strip('\x00')
                    except:
                        sys_info['Initial date'] = 'Unknown'
                else:
                    sys_info['Initial date'] = 'Unknown'

                # Model/Board id/Firmware rev./Firmware build: only readable
                # once a validating Gen3 VIN offset pins down which of the
                # two known byte-shifts this file uses (see above). Each
                # field degrades to 'Unknown' independently on its own read
                # failure or implausible content, rather than one bad field
                # taking the others down with it - a short/truncated file
                # can validate a VIN yet still be too short for a later
                # field to be in bounds.
                if gen3_vin_offset is not None:
                    shift = gen3_vin_offset - 0x29

                    try:
                        model = log.unpack_str(0x19 + shift, count=16).strip('\x00')
                        sys_info['Model'] = model if model and BinaryTools.is_printable(model) else 'Unknown'
                    except Exception:
                        sys_info['Model'] = 'Unknown'

                    try:
                        sys_info['Board rev.'] = log.unpack('uint8', 0x65 + shift)
                    except Exception:
                        sys_info['Board rev.'] = 'Unknown'

                    try:
                        sys_info['Firmware rev.'] = log.unpack('uint8', 0x67 + shift)
                    except Exception:
                        sys_info['Firmware rev.'] = 'Unknown'

                    try:
                        fw_build = log.unpack_str(0x6B + shift, count=32).strip('\x00')
                        sys_info['Firmware build'] = fw_build if fw_build and BinaryTools.is_printable(fw_build) else 'Unknown'
                    except Exception:
                        sys_info['Firmware build'] = 'Unknown'
                else:
                    # No validating VIN offset found (filename fallback case
                    # above) - none of these are safe to read at either
                    # candidate shift, so all four stay 'Unknown', matching
                    # this branch's behavior before this offsets were added.
                    sys_info['Model'] = 'Unknown'
                    sys_info['Firmware rev.'] = 'Unknown'
                    sys_info['Board rev.'] = 'Unknown'
                    sys_info['Firmware build'] = 'Unknown'

                # Prefer entry type 0xfb's own decode when it's available.
                # The fixed offsets above read raw file bytes directly,
                # with no concept of the entry-level byte-stuffing
                # (unescape_block) every real entry decoder in this parser
                # already accounts for; a literal 0xfe escape byte
                # anywhere in the entry before a target offset silently
                # shifts what gets read there, with no error and no
                # degrade-to-'Unknown' - confirmed on 7 real files where
                # this corrupted Board rev./Firmware rev. to 0/0 (see
                # analysis/gen3_header_escape_byte_fix.md).
                # Gen2.mbb_system_information() reads the same
                # already-unescaped payload parse_entry() builds for every
                # other decoder, so it isn't exposed to this at all -
                # reused directly here rather than duplicating its
                # unescaping and shift-search logic. Only attempted when
                # byte 0 is really 0xb2: that's the only case where entry
                # 1 sits at address 0 (confirmed empirically - the other
                # ring-buffer detection path, the 262144-byte
                # \xa1\xa1\xa1\xa1 fallback, never has a live 0xfb entry
                # findable this way). Falls back to the fixed-offset
                # values above unchanged if byte 0 isn't 0xb2, if the
                # entry there isn't really type 0xfb, or if
                # mbb_system_information() itself declines (a BMS-side or
                # unrecognized payload) - Firmware build is left as the
                # fixed-offset method computed it either way, since the
                # entry decoder doesn't read that field (see
                # analysis/type_0xfb_decode.md Step 3).
                if log.raw()[0] == 0xb2:
                    try:
                        raw = log.raw()
                        entry_length = raw[1]
                        unescaped = BinaryTools.unescape_block(raw[2:entry_length])
                        if len(unescaped) >= 6 and unescaped[0] == 0xfb:
                            fb_entry = Gen2.mbb_system_information(unescaped[5:])
                            fb_data = fb_entry.get('structured_data')
                            if fb_data and 'vin' in fb_data:     # the MBB record (a BMS one has no VIN)
                                header_vin = fb_data['vin']
                                sys_info['VIN'] = fb_data['vin']
                                sys_info['Model'] = fb_data['model']
                                sys_info['Board rev.'] = fb_data['board_rev']
                                sys_info['Firmware rev.'] = fb_data['firmware_rev']
                    except Exception:
                        pass

            else:
                # Legacy format - use original logic
                log.require_length(0x252 + 17, 'the classic VIN fields')
                vin_v0 = log.unpack_str(0x240, count=17)  # v0 (Gen2)
                vin_v1 = log.unpack_str(0x252, count=17)  # v1 (Gen2 2019+)
                vin_v2 = log.unpack_str(0x029, count=17, encoding='latin_1')  # v2 (Gen3)
                if is_vin(vin_v0):
                    log_version = REV0
                    sys_info['Serial number'] = log.unpack_str(0x200, count=21)
                    sys_info['VIN'] = header_vin = vin_v0
                    sys_info['Firmware rev.'] = log.unpack('uint16', 0x27b)
                    sys_info['Board rev.'] = log.unpack('uint16', 0x27d)
                    model_offset, model_count = 0x27f, CLASSIC_MODEL_FIELD_LENGTH
                elif is_vin(vin_v1):
                    log_version = REV1
                    sys_info['Serial number'] = log.unpack_str(0x210, count=13)
                    sys_info['VIN'] = header_vin = vin_v1
                    sys_info['Firmware rev.'] = log.unpack('uint16', 0x266)
                    # uint16 @ 0x268, directly after Firmware rev., mirroring
                    # REV0's own Firmware rev./Board rev. layout. Confirmed
                    # against 1,982 true-REV1 files: a closed set of 8
                    # values, 93%+ per-VIN stable - see
                    # analysis/rev1_board_rev.md and
                    # analysis/issue11_status.md section 0c.
                    # The revision itself is the byte at 0x269: 0x268 holds a
                    # constant 0xa4 in every REV1 MBB header, so the uint16
                    # read 0x0ba4 = 2980 for board rev. 11. In all 179 REV1
                    # files whose own log text says "Initializing board rev
                    # setting to NN", NN equals the byte at 0x269. A header
                    # without the 0xa4 byte (blank or erased) keeps the
                    # uint16 read.
                    try:
                        log.require_length(0x26a, 'the board revision')
                        sys_info['Board rev.'] = self.classic_board_rev(log.raw(), 0x268, REV1)
                    except Exception:
                        sys_info['Board rev.'] = 'Unknown'
                    # 0x26B is a lead byte (0xaa, or 0x41 on board rev. 420),
                    # not part of the model: the model starts at 0x26C.
                    model_offset, model_count = 0x26C, CLASSIC_MODEL_FIELD_LENGTH
                elif is_vin(vin_v2):
                    log_version = REV2
                    sys_info['Serial number'] = log.unpack_str(0x03C, count=13)
                    sys_info['VIN'] = header_vin = vin_v2
                    sys_info['Firmware rev.'] = log.unpack_str(0x06b, count=7)
                    sys_info['Board rev.'] = log.unpack_str(0x05C, count=8)
                    model_offset, model_count = 0x019, 3
                else:
                    logger.warning("Unknown Log Format")
                    # Distinct sentinel, not REV0: none of the three legacy VIN
                    # offsets validated here, so this file isn't a confirmed
                    # REV0 log and shouldn't be indistinguishable from one
                    # (see analysis/issue11_status.md, section 0b).
                    log_version = REV_UNKNOWN
                    # No VIN-shaped value at any known offset; settled below.
                    sys_info['VIN'] = 'Unknown'
                    # Match REV3's pattern for fields we have no offset to read:
                    # explicitly 'Unknown', not simply absent from sys_info.
                    # Nothing downstream currently indexes these keys directly
                    # without a presence check (verified: the text emitter only
                    # iterates header_info.items(), the JSON emitter never reads
                    # header_info for these fields at all - see
                    # analysis/fix_rev3_detection.md - and the merge operators
                    # guard with `key not in ...` before indexing), so this is
                    # about consistent, honest output, not a crash fix.
                    sys_info['Serial number'] = 'Unknown'
                    sys_info['Firmware rev.'] = 'Unknown'
                    sys_info['Board rev.'] = 'Unknown'
                    model_offset, model_count = 0x27f, 3
                legacy_header = log_version != REV_UNKNOWN

                name_vin = self.log_file.get_filename_vin()
                if header_vin is None:
                    logger.warning("VIN unreadable: %s", vin_v0)
                elif name_vin and header_vin != name_vin:
                    logger.warning("VIN mismatch: header:%s filename:%s", header_vin, name_vin)
                log.require_length(model_offset + model_count, 'the model field')
                sys_info['Model'] = log.unpack_str(model_offset, count=model_count)
                sys_info['Initial date'] = log.unpack_str(0x2a, count=20)

            # A classic MBB header block that is in the file but not at the
            # standard offsets: the capture window starts a multiple of 0x100
            # bytes before or after flash address 0, the header image sits
            # near the end of a rotated capture, or a 131,072-byte file keeps
            # the block at 0x800 (see find_shifted_classic_header). Tried only
            # when no header VIN was found above, and never on an FST/Gen3
            # file. Only the header fields change: log_version and the entry
            # walk stay as they were, because the entries header's ring
            # pointers are not adjusted for the shift.
            if header_vin is None and not Gen2.is_fst_platform_file(log.raw()):
                shifted = self.find_shifted_classic_header(log.raw())
                if shifted is not None:
                    self.shifted_classic_header = True
                    header_vin = shifted['VIN']
                    for key in ('Serial number', 'VIN', 'Firmware rev.', 'Board rev.', 'Model'):
                        sys_info[key] = shifted[key]
                    legacy_header = True
                    # The initial date read above (fixed 0x2a, or the first
                    # a1a1a1a1 in the file) is replaced only when it is not a
                    # date and the shifted header image has one.
                    if (shifted['Initial date'] is not None
                            and not self._SHIFTED_DATE_RE.fullmatch(sys_info.get('Initial date') or '')):
                        sys_info['Initial date'] = shifted['Initial date']
        if len(sys_info) == 0 and (self.log_file.is_bms() or self.log_file.is_unknown()):
            # Ring buffer format (2024+ firmware) files start directly with
            # log entries, the same board-agnostic 0xb2 marker the MBB
            # branch above checks for. Checked here first, before byte 0x4
            # is read at all, so these files don't fall through into the
            # classic dispatch below and get read against offsets that
            # don't apply to them - see analysis/bms_serial_recovery.md
            # Part 2. Not a reuse of the MBB branch's REV3 handling above:
            # that branch's serial/date logic depends on locating an
            # \xa1\xa1\xa1\xa1 fencepost that analysis/bms_serial_recovery.md
            # Part 3 confirmed does not exist in these files, so this is
            # separate, BMS-specific handling.
            if log.raw()[0] == 0xb2:
                log_version = REV3  # Ring buffer format
                legacy_header = True
                sys_info['Initial date'] = 'Unknown'

                # Board serial: three shapes are known in the corpus
                # (RKT-NNNNNNNN, SJNNNNZERNNNN, and a newer IMINNNNNNNNN
                # batch), and none are matched directly here. The field is
                # instead located by its null-byte boundaries - a printable
                # run of 4+ characters bounded by null bytes on both sides,
                # searched in the first 0x200 bytes where this header lives
                # (analysis/bms_serial_recovery.md Part 3). A shape-specific
                # regex tried during analysis silently mismatched two of the
                # three known shapes and missed the third entirely, so this
                # searches generically instead of assuming a shape - see
                # analysis/bms_serial_recovery_followup.md Task 1.
                header_bytes = log.raw()[:0x200]
                fst_bms = Gen2.is_fst_platform_file(log.raw()) and self.log_file.is_bms()
                board_match = re.search(rb'\x00{4,10}([\x21-\x7e]{4,20})\x00', header_bytes)
                if board_match:
                    board_offset = board_match.start(1)
                    sys_info['BMS serial number'] = board_match.group(1).decode('ascii', 'replace')

                    # Pack serial sits 16 bytes after the board serial's own
                    # start. A few files have it shifted one byte later than
                    # that; stripping leading nulls before the printability
                    # check recovers those too (same source, Task 1).
                    # Not on FST/Gen3 BMS: there that position is the header
                    # entry's BCBM id (shown as 'BCBM id' below), or the board
                    # part number when the header is one byte short.
                    if not fst_bms:
                        pack_field = bytes(header_bytes[board_offset + 16:board_offset + 32])
                        pack_str = pack_field.lstrip(b'\x00').split(b'\x00')[0].decode('ascii', 'replace')
                        if len(pack_str) >= 4 and BinaryTools.is_printable(pack_str):
                            sys_info['Pack serial number'] = pack_str
                        else:
                            sys_info['Pack serial number'] = 'Unknown'
                else:
                    sys_info['BMS serial number'] = 'Unknown'
                    if not fst_bms:
                        sys_info['Pack serial number'] = 'Unknown'

                # FST/Gen3 BMS: the header entry's own fields, read from the
                # un-escaped entry (Gen2.fst_bms_header_fields). Its serial
                # replaces the null-bounded search above when readable.
                fst_header = Gen2.fst_header_entry(log.raw())
                if fst_header is not None:
                    for key, value in Gen2.fst_bms_header_fields(fst_header):
                        sys_info[key] = value
                if fst_bms:
                    # FST/Gen3 BMS has no pack serial field
                    self.header_json_fields['pack_serial_number'] = None
                    for key, json_key in (('Module model', 'module_model'), ('BCBM id', 'bcbm_id'),
                                          ('Firmware part', 'firmware_part'), ('Firmware build', 'firmware_build')):
                        if key in sys_info:
                            self.header_json_fields[json_key] = sys_info[key]
            else:
                # Check for two log formats:
                log.require_length(0x12 + 20, 'the classic BMS header')
                log_version_code = log.unpack('uint8', 0x4)
                # The layout tag is c0 c0 c0 c0 at 0x300, not byte 0x4.
                # Byte 0x4 is a per-pack value: it is constant for a given
                # pack and follows the pack's age (0 of 869 distinct packs
                # show more than one value), so it is not a format revision.
                # Every classic BMS file with the tag has the REV1 layout
                # (board serial at 0x310, pack serial at 0x331): 1,495
                # unique files carry it, byte 0x4 = 0xde in 809, 0xca in
                # 399, 0xd4 in 285 and 0xe8 in 2. Before this check the
                # 0xca/0xd4/0xe8 files (686) fell through to the REV0
                # offsets and printed garbage. 0 of 598 0xb6 files carry
                # the tag. See analysis/issues_39_40.md Part A.
                if log.raw()[0x300:0x304] == b'\xc0\xc0\xc0\xc0':
                    log_version = REV1
                elif log_version_code == 0xb6:
                    log_version = REV0
                elif log_version_code == 0xde:
                    log_version = REV1
                elif log_version_code == 0x79:
                    log_version = REV2
                else:
                    logger.warning("Unknown Log Format: %s", log_version_code)
                legacy_header = (log.raw()[0x300:0x304] == b'\xc0\xc0\xc0\xc0'
                                 or log_version_code in (0xb6, 0xde, 0x79))
                sys_info['Initial date'] = log.unpack_str(0x12, count=20)
                if log_version == REV0:
                    log.require_length(0x320 + 8, 'the BMS serial numbers')
                    # Same idea as the REV1 shape gate below. REV0 board
                    # serials have the form YYYY_bms_xxxxxx_NNNNN, so the
                    # underscore is allowed here; pack serials never contain
                    # one. Anything else at these offsets is log text, binary
                    # or blank from a damaged or shifted header (33 unique
                    # files: 26 board and 28 pack values) and is shown as
                    # 'Unknown'. No serial-shaped value is affected.
                    board_serial = log.unpack_str(0x300, count=21)
                    pack_serial = log.unpack_str(0x320, count=8)
                    sys_info['BMS serial number'] = (
                        board_serial if re.fullmatch(r'[A-Za-z0-9_-]{4,}', board_serial) else 'Unknown')
                    sys_info['Pack serial number'] = (
                        pack_serial if re.fullmatch(r'[A-Za-z0-9-]{4,}', pack_serial) else 'Unknown')
                elif log_version == REV1:
                    log.require_length(0x331 + 8, 'the BMS serial numbers')
                    # Board serial: REV1's header carries the same 16-byte
                    # binary block REV0 also has (a counter/pointer run, not
                    # text) immediately before the board-serial string, so
                    # the string itself sits at a fixed offset 0x10 later
                    # than REV0's (0x310, not 0x300) - confirmed directly,
                    # not assumed, and holds at full population scale: 802
                    # of 808 classic (non-ring-buffer) REV1 files (99.3%)
                    # read a plausible value there. Same two shapes already
                    # known from REV0 and the ring-buffer format
                    # (RKT-NNNNNNNN, SJNNNNZERNNNN/SJNNNZERNNNN) - an
                    # independent cross-check, not a new shape guessed at
                    # for this population. The 6 files (0.7%) that don't
                    # read plausibly here are real, distinct captures (not
                    # duplicates or corrupt files - each decodes near 100%
                    # known-type), but share one identical, non-text 96-byte
                    # block at this exact offset across otherwise-unrelated
                    # VINs; root cause not found, degrades to 'Unknown'
                    # rather than emit that block as a fake serial. One real
                    # file's own error-log section (normally at a later
                    # offset, 0x400 - size_classes.md) starts early enough to
                    # overwrite this field with a fragment of log text
                    # ("ed: 9570 mV") that is printable but not serial-shaped
                    # (a space and a colon; every real board serial found
                    # across the full population is alphanumeric plus an
                    # optional dash) - excluded by requiring that shape
                    # rather than plain printability, confirmed this rejects
                    # only that one file out of 807 real recoveries.
                    board_serial = log.unpack_str(0x310, count=21)
                    if re.fullmatch(r'[A-Za-z0-9-]{4,}', board_serial):
                        sys_info['BMS serial number'] = board_serial
                    else:
                        sys_info['BMS serial number'] = 'Unknown'
                    sys_info['Pack serial number'] = log.unpack_str(0x331, count=8)
                elif log_version == REV2:
                    log.require_length(0x06c + 7, 'the BMS serial numbers')
                    sys_info['BMS serial number'] = log.unpack_str(0x038, count=13)
                    sys_info['Pack serial number'] = log.unpack_str(0x06c, count=7)
        elif self.log_file.is_unknown():
            sys_info['System info'] = 'unknown'
        # The initial date is the firmware's build date text, "Mmm dd yyyy
        # hh:mm:ss". Anything else at that offset (log text, numbers or binary
        # from a damaged or overwritten header) is not a date: 'Unknown', as
        # for the other header fields that cannot be read.
        if 'Initial date' in sys_info and not self.is_build_date_text(sys_info['Initial date']):
            sys_info['Initial date'] = 'Unknown'
        # The model is a known model code or printable letters and digits;
        # log text fragments and binary bytes from a damaged header are not.
        if 'Model' in sys_info:
            sys_info['Model'] = Gen2.model_text(sys_info['Model'])
        # A serial the firmware never set reads UNINITIALIZED (or its start,
        # in a narrower field): not a serial.
        for key in ('Serial number', 'BMS serial number', 'Pack serial number'):
            if Gen2.is_unset_serial(sys_info.get(key)):
                sys_info[key] = 'Unknown'
        self.vin_source = self.settle_vin(sys_info, header_vin)

        # log_info.platform: 'gen3' for files that start with an FST/Gen3
        # system information entry; 'legacy' for files that start with the
        # classic MBB or BMS magic or whose legacy layout was identified
        # above; null otherwise. page_stats for FST/Gen3 BMS files only.
        if Gen2.is_fst_platform_file(log.raw()):
            self.header_json_fields['platform'] = 'gen3'
            if self.log_file.is_bms():
                self.header_json_fields['page_stats'] = Gen2.fst_bms_page_stats(log.raw())
        else:
            legacy_magic = bytes(log.raw()[:4]) in (b'MBB\x00', b'BMS\x00')
            self.header_json_fields['platform'] = 'legacy' if legacy_header or legacy_magic else None
        return log_version, sys_info

    # Classic MBB header block layouts, offsets from the block base as the
    # standard path reads them at base 0: (VIN, serial, serial length, first
    # run date, the a0a0a0a0 fence, Firmware rev. u16, Board rev. u16, Model).
    SHIFTED_HEADER_LAYOUTS = (
        (REV1, 0x252, 0x210, 13, 0x231, 0x200, 0x266, 0x268, 0x26C),
        (REV0, 0x240, 0x200, 21, 0x220, 0x257, 0x27b, 0x27d, 0x27f),
    )
    _SHIFTED_DATE_RE = re.compile(r'[A-Z][a-z]{2} [ 0-9][0-9] [0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2}')
    _SHIFTED_SERIAL_RE = re.compile(r'[A-Za-z0-9_-]{8,}')
    _SHIFTED_MODEL_RE = re.compile(r'[A-Z0-9_]{2,%d}' % (CLASSIC_MODEL_FIELD_LENGTH - 1))

    @classmethod
    def is_build_date_text(cls, text):
        """True for a firmware build date as the header stores it,
        "Mmm dd yyyy hh:mm:ss" (C __DATE__ and __TIME__; the day may be
        space-padded), naming a real date and time."""
        if not isinstance(text, str) or not cls._SHIFTED_DATE_RE.fullmatch(text):
            return False
        try:
            datetime.strptime(text, '%b %d %Y %H:%M:%S')
        except ValueError:
            return False
        return True

    @classmethod
    def classic_board_rev(cls, raw, offset, version):
        """Board rev. at offset in a classic MBB header: on REV1 the byte
        after the constant REV1_BOARD_REV_LEAD (see get_version_and_header),
        else the uint16 read there."""
        if version == REV1 and raw[offset] == cls.REV1_BOARD_REV_LEAD:
            return raw[offset + 1]
        return BinaryTools.unpack('uint16', raw, offset)

    @classmethod
    def find_shifted_classic_header(cls, raw):
        """The fields of a classic MBB header block found at a 0x100-aligned
        base other than 0, or None. Bases are tried nearest to 0 first. A
        block is accepted only when every neighbouring field has the shape
        the standard layout has: the a0a0a0a0 fence, a VIN that passes the
        check digit, a first run date, a serial number and a model. Where a
        file holds more than one such block, all copies seen in real files
        carry the same values (analysis/legacy_mbb_shifted_header.md)."""
        size = len(raw)
        bases = sorted((b for b in range(-0x200, size, 0x100) if b != 0),
                       key=lambda b: (abs(b), b < 0))
        for base in bases:
            for (version, vin_o, serial_o, serial_n, date_o, fence_o,
                 firmware_o, board_o, model_o) in cls.SHIFTED_HEADER_LAYOUTS:
                if base + min(serial_o, fence_o) < 0 or base + model_o + CLASSIC_MODEL_FIELD_LENGTH > size:
                    continue
                if raw[base + fence_o:base + fence_o + 4] != b'\xa0\xa0\xa0\xa0':
                    continue
                vin = BinaryTools.unpack_str(raw, base + vin_o, count=17)
                if not is_valid_vin_checksum(vin):
                    continue
                date = BinaryTools.unpack_str(raw, base + date_o, count=20)
                serial = BinaryTools.unpack_str(raw, base + serial_o, count=serial_n)
                model = BinaryTools.unpack_str(raw, base + model_o, count=CLASSIC_MODEL_FIELD_LENGTH)
                if not (cls._SHIFTED_DATE_RE.fullmatch(date)
                        and cls._SHIFTED_SERIAL_RE.fullmatch(serial)
                        and cls._SHIFTED_MODEL_RE.fullmatch(model)):
                    continue
                # The initial date of the same header image: a1a1a1a1 at
                # base + 0x26, the date at base + 0x2a, as at base 0.
                initial_date = None
                if base + 0x26 >= 0 and raw[base + 0x26:base + 0x2a] == b'\xa1\xa1\xa1\xa1':
                    initial_date = BinaryTools.unpack_str(raw, base + 0x2a, count=20)
                    if not cls._SHIFTED_DATE_RE.fullmatch(initial_date):
                        initial_date = None
                return OrderedDict([
                    ('layout', version),
                    ('base', base),
                    ('Serial number', serial),
                    ('VIN', vin),
                    ('Firmware rev.', BinaryTools.unpack('uint16', raw, base + firmware_o)),
                    ('Board rev.', cls.classic_board_rev(raw, base + board_o, version)),
                    ('Model', model),
                    ('Initial date', initial_date),
                ])
        return None

    def settle_vin(self, sys_info, header_vin):
        """Set sys_info['VIN'] by the VIN rule and return its source:
        'header' for the VIN in the file's own header, else 'filename' for a
        VIN in the file name that passes the check digit, else None with the
        VIN shown as Unknown. A header without a VIN field (BMS) gets a VIN
        line, placed first, only when the file name supplies one."""
        if header_vin:
            sys_info['VIN'] = header_vin
            return 'header'
        name_vin = self.log_file.get_filename_vin()
        if name_vin:
            had_vin = 'VIN' in sys_info
            sys_info['VIN'] = name_vin
            if not had_vin:
                sys_info.move_to_end('VIN', last=False)
            return 'filename'
        if 'VIN' in sys_info:
            sys_info['VIN'] = 'Unknown'
        return None

    def get_entries_and_counts(self, log: LogFile):
        logger = logger_for_input(log.file_path)
        raw_log = log.raw()
        if self.log_version == REV3:
            # Ring buffer format - entries start at beginning of file
            entries_header_idx = log.index_of_sequence(b'\xa2\xa2\xa2\xa2')
            if entries_header_idx is not None:
                entries_end = log.unpack('uint32', 0x4, offset=entries_header_idx)
                entries_start = log.unpack('uint32', 0x8, offset=entries_header_idx)
                claimed_entries_count = log.unpack('uint32', 0xc, offset=entries_header_idx)
                logger.info('Event log header found: start=0x%x, end=0x%x, count=%d',
                           entries_start, entries_end, claimed_entries_count)

                # For ring buffer, entries start at 0x0000 and wrap around
                if entries_start >= entries_end:
                    event_log = raw_log[entries_start:] + raw_log[0:entries_end]
                else:
                    event_log = raw_log[entries_start:entries_end]
            else:
                # Fallback: scan entire file for entries
                logger.warning("No event log header found, scanning entire file")
                event_log = raw_log
                claimed_entries_count = 0

            entries_count = event_log.count(b'\xb2')
            logger.info('%d entries found (%d claimed)', entries_count, claimed_entries_count)

        elif self.log_version < REV2:
            # handle missing header index
            entries_header_idx = log.index_of_sequence(b'\xa2\xa2\xa2\xa2')
            if entries_header_idx is not None:
                entries_end = log.unpack('uint32', 0x4, offset=entries_header_idx)
                entries_start = log.unpack('uint32', 0x8, offset=entries_header_idx)
                claimed_entries_count = log.unpack('uint32', 0xc, offset=entries_header_idx)
                entries_data_begin = entries_header_idx + 0x10
            else:
                entries_end = len(raw_log)
                entries_start = log.index_of_sequence(b'\xb2')
                if entries_start is None:
                    # No header and no entry marker anywhere: there is nothing
                    # to walk. Was a bare "None >= int" TypeError below.
                    raise UnreadableLogError(log.describe_no_entries())
                entries_data_begin = entries_start
                claimed_entries_count = 0

            # Handle data wrapping across the upper bound of the ring buffer
            if entries_start >= entries_end:
                event_log = raw_log[entries_start:] + \
                            raw_log[entries_data_begin:entries_end]
            else:
                event_log = raw_log[entries_start:entries_end]

            # count entry headers
            entries_count = event_log.count(b'\xb2')

            logger.info('%d entries found (%d claimed)', entries_count, claimed_entries_count)
        elif self.log_version == REV2:
            entries_count, event_log = self.get_gen3_entries(log, raw_log)

        return entries_count, event_log

    def get_gen3_entries(self, log, raw_log):
        self.gen3_fencepost_byte0 = raw_log[0x0a]  # before log_type
        self.gen3_fencepost_byte2 = raw_log[0x0c]  # before log_type
        first_fencepost_re = re.compile(
            bytes([self.gen3_fencepost_byte0, ord('.'), self.gen3_fencepost_byte2]))
        match = re.search(first_fencepost_re, raw_log)
        if not match:
            raise ValueError()
        first_fencepost_value = match.group(0)[1]
        # chrg_fencepost = b'\xff\xff' + bytes('CHRG', encoding='utf8')
        # chrg_indexes = log.indexes_of_sequence(chrg_fencepost)
        # another_fencepost = b'\x80\x00\xa2\xa2\x01\x00'
        entries_end = len(raw_log)
        entries_count = 0
        event_log = []
        event_start = match.start(0)
        current_fencepost_value = first_fencepost_value
        current_fencepost = self.event_fencepost(current_fencepost_value)
        while event_start is not None and event_start < entries_end:
            next_event_start = log.index_of_sequence(current_fencepost, start=event_start + 1)
            if next_event_start is not None:
                event_start = next_event_start
            next_fencepost = self.next_event_fencepost(current_fencepost)
            event_end = log.index_of_sequence(next_fencepost, start=event_start + 1)
            while event_end is None or event_end - event_start > 256:
                next_fencepost = self.next_event_fencepost(next_fencepost)
                event_end = log.index_of_sequence(next_fencepost, start=event_start + 1)
                if next_fencepost == current_fencepost:
                    break
            event_payload = raw_log[event_start - 4:event_end - 4 if event_end else event_end]
            event_log.append(event_payload)
            entries_count += 1
            current_fencepost = next_fencepost
            if event_end is None or event_end >= entries_end:
                break
        return entries_count, event_log

    def event_fencepost(self, value):
        return bytes([self.gen3_fencepost_byte0, value, self.gen3_fencepost_byte2])

    def next_event_fencepost(self, previous_event_fencepost):
        previous_value = 0
        if isinstance(previous_event_fencepost, int):
            previous_value = previous_event_fencepost
        elif isinstance(previous_event_fencepost, bytes):
            previous_value = previous_event_fencepost[1]
        next_value = previous_value + 1
        # Wraparound that avoids certain other common byte sequences:
        if next_value == 0xfe:
            next_value = 0xff
        elif next_value == 0x00:
            next_value = 0x01
        if next_value > 0xff:
            next_value = 0x01
        return self.event_fencepost(next_value)

    header_divider = \
        '+--------+----------------------+--------------------------+----------------------------------\n'

    def has_official_output_reference(self):
        return self.log_version < REV2 or self.log_version == REV3

    @staticmethod
    def _event_text(entry):
        """The event as the text and tabular writers show it: a newline inside a Gen3 text message
        becomes " | " so the entry stays on one line (JSON keeps the real newline)."""
        return entry.event.replace('\n', ' | ') if entry.event_has_newline else entry.event

    def emit_tabular_decoding(self, output_file: str, out_format='tsv', logger=None, start_time=None, end_time=None, unnest=False):
        file_suffix = '.tsv' if out_format == 'tsv' else '.csv'
        tabular_output_file = output_file.replace('.txt', file_suffix, 1)
        field_sep = '\t' if out_format == 'tsv' else CSV_DELIMITER
        record_sep = os.linesep
        # Modify headers based on unnest option
        if unnest:
            headers = ['entry', 'timestamp', 'log_level', 'message', 'condition_key', 'condition_value', 'uninterpreted']
        else:
            headers = ['entry', 'timestamp', 'log_level', 'message', 'conditions', 'uninterpreted']

        if not logger:
            logger = logger_for_input(self.log_file.file_path)

        # Use cached processed entries with optional time filtering (OPTIMIZED)
        processed_entries = self._get_processed_entries(start_time, end_time)

        with open(tabular_output_file, 'w', encoding='utf-8') as output:
            def write_row(values):
                output.write(field_sep.join(values) + record_sep)

            write_row(headers)

            # Write processed entries
            for entry in processed_entries:
                if unnest and entry.structured_data:
                    # Unnest structured data into multiple rows
                    for key, value in entry.structured_data.items():
                        row_values = [
                            str(entry.entry_number),
                            entry.timestamp,
                            entry.log_level,
                            self._event_text(entry),
                            key,
                            # Not str(value): print_value_tabular() already
                            # documents that it renders None as an empty
                            # cell. Pre-stringifying here turned every
                            # None-valued field, including a marker-
                            # corrupted one (Gen2._withhold_marker_corrupted_fields)
                            # or one a decoder simply never applies to this
                            # entry (debug_message()'s SOC path,
                            # battery_status()'s precharge_percent outside
                            # its one applicable event), into the literal
                            # text "None" before print_value_tabular() ever
                            # saw it, defeating that documented contract.
                            # Fixed on fix/none-value-rendering, this branch
                            # rebased onto it (see analysis/
                            # marker_field_corruption_wording_and_none_rendering.md).
                            value,
                            entry.uninterpreted
                        ]
                        write_row([print_value_tabular(x) for x in row_values])
                else:
                    # Standard single-row format
                    if unnest:
                        # For unnest format but no structured data, use empty key/value
                        row_values = [
                            str(entry.entry_number),
                            entry.timestamp,
                            entry.log_level,
                            self._event_text(entry),
                            '',  # condition_key
                            entry.conditions,  # condition_value (original conditions text)
                            entry.uninterpreted
                        ]
                    else:
                        # Use JSON-encoded structured data in conditions field if available
                        conditions_output = entry.conditions
                        if entry.structured_data:
                            conditions_output = json.dumps(entry.structured_data, separators=(',', ':'))

                        row_values = [
                            str(entry.entry_number),
                            entry.timestamp,
                            entry.log_level,
                            self._event_text(entry),
                            conditions_output,
                            entry.uninterpreted
                        ]
                    write_row([print_value_tabular(x) for x in row_values])

        logger_for_input(self.log_file.file_path).info('Saved to %s', tabular_output_file)

    def emit_json_decoding(self, output_file: str, logger=None, start_time=None, end_time=None):
        """Generate JSON output with structured log entries"""
        json_output_file = output_file.replace('.txt', '.json', 1)

        if not logger:
            logger = logger_for_input(self.log_file.file_path)

        # Use cached processed entries with optional time filtering (OPTIMIZED)
        processed_entries = self._get_processed_entries(start_time, end_time)

        # Prepare the JSON structure
        log_info = self.log_info_fields()
        if getattr(self, 'merge_sources', None):
            log_info['source_files'] = self.source_files
        json_output = {
            'metadata': {
                'source_file': self.log_file.file_path,
                # output_log_type(), the same value the text output's title shows
                'log_type': self.output_log_type(),
                'parser_version': f'zero-log-parser-{PARSER_VERSION}',
                'generated_at': datetime.now().isoformat(),
                'timezone': f'UTC{self.timezone_offset/3600:+.1f}' if self.timezone_offset else 'UTC+0.0',
                'total_entries': len(processed_entries)
            },
            # Same source the text output's header block prints
            # (self.header_info, from get_version_and_header); nothing ever
            # set self.vin etc., so the old getattr() reads were always
            # 'Unknown'. See analysis/json_emitter_fix.md.
            'log_info': log_info,
            'entries': []
        }

        # Convert processed entries to JSON format
        for entry in processed_entries:
            json_entry = {
                'entry_number': entry.entry_number,
                # Power-on-only entries have no time of day (see uptime_s) and
                # invalid ones no usable date (see raw_timestamp): null here
                'timestamp': None if entry.time_source in ('uptime', 'invalid') else entry.timestamp,
                'sort_timestamp': entry.sort_timestamp,
                'log_level': entry.log_level,
                'event': entry.event,
                'conditions': entry.conditions if entry.conditions and not entry.structured_data else None,
                'uninterpreted': entry.uninterpreted if entry.uninterpreted else None,
                'is_structured_data': entry.has_structured_data,
                'message_type': entry.message_type
            }

            # Add structured data if available
            if entry.structured_data:
                json_entry['structured_data'] = entry.structured_data

            # Gen3 text restored from the template table: additive fields, only on those entries
            if entry.text_restored:
                json_entry['text_restored'] = True
                json_entry['restored_spans'] = entry.restored_spans
                json_entry['restoration_kind'] = entry.restoration_kind
                json_entry['restoration_reading'] = entry.restoration_reading
                json_entry['template_id'] = entry.template_id
                json_entry['event_as_read'] = entry.event_as_read

            # Additive time provenance fields (see JSON_STRUCTURE.md)
            json_entry['raw_timestamp'] = entry.raw_timestamp
            if entry.uptime_s is not None:
                json_entry['uptime_s'] = entry.uptime_s
            json_entry['time_source'] = entry.time_source
            if entry.time_repair is not None:
                json_entry['time_repair'] = entry.time_repair
            if entry.frame_repair is not None:
                json_entry['frame_repair'] = entry.frame_repair
            if entry.follows_entry_number is not None:
                json_entry['follows_entry_number'] = entry.follows_entry_number
            if entry.time_note is not None:
                json_entry['time_note'] = entry.time_note
            # A merged log only (merge_log_data)
            if entry.source_file is not None:
                json_entry['source_file'] = entry.source_file
                json_entry['source_entry_number'] = entry.source_entry_number
                json_entry['matched_in'] = entry.matched_in

            json_output['entries'].append(json_entry)

        # Write JSON output
        try:
            with open(json_output_file, 'w', encoding='utf-8') as f:
                json.dump(json_output, f, indent=2, ensure_ascii=False)
            logger.info('Saved to %s', json_output_file)
        except Exception as e:
            logger.error(f'Error writing JSON file {json_output_file}: {e}')
            raise

    def log_info_fields(self):
        """JSON log_info, as emit_json_decoding writes it for one file."""
        log_info = {
            'vin': self.header_info.get('VIN', 'Unknown'),
            'serial_number': self.header_info.get('Serial number', 'Unknown'),
            'initial_date': self.header_info.get('Initial date', 'Unknown'),
            'model': self.header_info.get('Model', 'Unknown'),
            'firmware_rev': self.header_info.get('Firmware rev.', 'Unknown'),
            'board_rev': self.header_info.get('Board rev.', 'Unknown'),
            'bms_serial_number': self.header_info.get('BMS serial number', 'Unknown'),
            'pack_serial_number': self.header_info.get('Pack serial number', 'Unknown'),
            # 'header', 'filename' (a check-digit-valid VIN in the file name) or None
            'vin_source': getattr(self, 'vin_source', None),
        }
        # values the header decode set for JSON only (get_version_and_header)
        log_info.update(getattr(self, 'header_json_fields', {}))
        if 'platform' in log_info:
            log_info['platform'] = self.output_platform()
        return log_info

    def board_identity(self):
        """What says which board a file is from (check_same_board): VIN (None
        unless from the header or a valid VIN in the file name), platform,
        board type, and BMS and pack serials (None when not given)."""
        li = self.log_info_fields()
        # a serial that is not readable text (a lone control byte) is a damaged header, not a serial
        given = lambda v: None if v in (None, '', 'Unknown') or not str(v).isprintable() else v
        settled = self.settled_identity()
        return {'vin': given(li['vin']) if li.get('vin_source') in ('header', 'filename') else None,
                'platform': settled['platform'], 'board': settled['board'], 'unclear': settled['unclear'],
                'bms_serial': given(li.get('bms_serial_number')), 'pack_serial': given(li.get('pack_serial_number'))}

    # Entry types, as the decode reads them, that only one board of a
    # platform writes. Legacy: every type here is in at least 97% of the files
    # whose header gives that board and in at most 0.7% of the other board's
    # files, a few misframed entries each. Gen3: the datasheet's one-board
    # ranges (Gen2.FST_MBB_ONLY_TYPES and FST_BMS_ONLY_TYPES); 0x4b-0x54 are
    # written by both boards. The platform sets are the legacy board types
    # against the whole Gen3 type range.
    IDENTITY_BOARD_TYPES = {
        ('legacy', LogFile.log_type_mbb): frozenset((0x28, 0x2a, 0x2c, 0x2d, 0x30, 0x33, 0x34, 0x36, 0x3c)),
        ('legacy', LogFile.log_type_bms): frozenset((0x03, 0x04, 0x08, 0x0b, 0x0d, 0x15, 0x16, 0x18)),
        ('gen3', LogFile.log_type_mbb): frozenset(Gen2.FST_MBB_ONLY_TYPES),
        ('gen3', LogFile.log_type_bms): frozenset(Gen2.FST_BMS_ONLY_TYPES),
    }
    IDENTITY_PLATFORM_TYPES = {
        'legacy': IDENTITY_BOARD_TYPES[('legacy', LogFile.log_type_mbb)]
        | IDENTITY_BOARD_TYPES[('legacy', LogFile.log_type_bms)],
        'gen3': frozenset(range(0x46, 0x8e)),
    }
    # An entry-type answer needs at least this many entries of the listed
    # types, and this share of them on one side.
    IDENTITY_TYPE_MINIMUM = 10
    IDENTITY_TYPE_SHARE = 0.9

    @classmethod
    def _identity_from_counts(cls, counts, sets):
        scores = {key: sum(counts.get(t, 0) for t in types) for key, types in sets.items()}
        total = sum(scores.values())
        best = max(scores, key=scores.get)
        if total >= cls.IDENTITY_TYPE_MINIMUM and scores[best] >= cls.IDENTITY_TYPE_SHARE * total:
            return best
        return None

    def identity_sources(self):
        """Board type and platform as each source gives them, in the order
        they are trusted: a list of (source, board, platform), None where a
        source gives nothing.
        - 'header': the header's own MBB or BMS (LogFile.get_header_log_type),
          else MBB when the classic MBB header block is found (a valid VIN at
          a classic offset, or the shifted block); log_info.platform.
        - 'entry types': the decoded entries' types (IDENTITY_BOARD_TYPES).
        - 'layout': the FST/Gen3 layout (the system information entry first,
          or the BMS page marker, which only a BMS writes) or the classic
          event log header (0xa2a2a2a2).
        - 'file name': its MBB or BMS mark."""
        if getattr(self, '_identity_sources', None) is not None:
            return self._identity_sources
        lf = self.log_file
        raw = lf.raw()
        header_board = lf.get_header_log_type()
        if header_board is None and (lf.has_classic_vin or getattr(self, 'shifted_classic_header', False)):
            header_board = LogFile.log_type_mbb
        header_platform = (getattr(self, 'header_json_fields', None) or {}).get('platform')
        counts = collections.Counter()
        for entry in self._get_processed_entries() or []:
            try:
                counts[int(entry.message_type, 16)] += 1
            except (TypeError, ValueError):
                pass
        by_types = self._identity_from_counts(counts, self.IDENTITY_BOARD_TYPES)
        type_platform = self._identity_from_counts(counts, self.IDENTITY_PLATFORM_TYPES)
        paged = Gen2.is_paged_bms_format(raw)
        if Gen2.is_fst_platform_file(raw) or paged:
            layout_platform = 'gen3'
        elif b'\xa2\xa2\xa2\xa2' in raw:
            layout_platform = 'legacy'
        else:
            layout_platform = None
        self._identity_sources = [
            ('header', header_board, header_platform),
            ('entry types', by_types[1] if by_types else None, type_platform),
            ('layout', LogFile.log_type_bms if paged else None, layout_platform),
            ('file name', lf.get_filename_log_type(), None),
        ]
        return self._identity_sources

    def settled_identity(self):
        """Board type and platform from identity_sources: the value the
        header, the entry types and the layout give, when those that give one
        agree; the file name's mark only when none of them gives a board type.
        Returns board, platform (None when not settled), board_from and
        platform_from (the sources that gave them) and unclear (a message
        when sources disagree, else None)."""
        if getattr(self, '_settled_identity', None) is not None:
            return self._settled_identity
        sources = self.identity_sources()
        result = {'board': None, 'platform': None, 'board_from': [], 'platform_from': [], 'unclear': None}
        problems = []
        for key, index in (('board', 1), ('platform', 2)):
            given = [(s[0], s[index]) for s in sources if s[index] is not None and s[0] != 'file name']
            values = {v for _n, v in given}
            if len(values) > 1:
                problems.append('%s: %s' % ('board type' if key == 'board' else 'platform',
                                            ', '.join('%s says %s' % (n, v) for n, v in given)))
                continue
            if values:
                result[key] = values.pop()
                result[key + '_from'] = [n for n, _v in given]
            elif key == 'board' and sources[3][1] is not None:
                result[key] = sources[3][1]
                result[key + '_from'] = ['file name']
        if problems:
            result['unclear'] = '; '.join(problems)
        self._settled_identity = result
        return result

    def output_log_type(self):
        """The board type the title and JSON metadata show: LogFile.log_type,
        or, where that is Unknown Type, the board the header block, the entry
        types or the layout settle (not the file name alone)."""
        if getattr(self, 'merged_identity', None):
            return self.merged_identity['board']
        log_type = self.log_file.log_type
        if log_type == LogFile.log_type_unknown:
            settled = self.settled_identity()
            if settled['board'] and settled['board_from'] != ['file name']:
                return settled['board']
        return log_type

    def output_platform(self):
        """log_info.platform as the output shows it: the header's, or, where
        the header gives none, the platform the entry types or layout settle."""
        if getattr(self, 'merged_identity', None):
            return self.merged_identity['platform']
        platform = (getattr(self, 'header_json_fields', None) or {}).get('platform')
        if platform is None:
            platform = self.settled_identity()['platform']
        return platform

    @classmethod
    def output_line_number_field(cls, line: int):
        return ' {line:05d}'.format(line=line)

    @classmethod
    def output_time_field(cls, time: str):
        return '     {time:>19s}'.format(time=time)

    def emit_zero_compatible_decoding(self, output_file: str, logger=None, start_time=None, end_time=None):
        with codecs.open(output_file, 'wb', 'utf-8-sig') as f:
            logger = logger_for_input(self.log_file.file_path)

            def write_line(text=None):
                f.write(text + '\n' if text else '\n')

            write_line('Zero ' + self.output_log_type() + ' log')
            write_line()

            for k, v in self.header_info.items():
                if k == 'VIN' and getattr(self, 'vin_source', None) == 'filename':
                    k = 'VIN (from filename)'
                write_line('{0:18} {1}'.format(k, v))

            # Add timezone information
            tz_hours = self.timezone_offset / 3600
            if tz_hours >= 0:
                tz_str = f'UTC+{tz_hours:.1f}'
            else:
                tz_str = f'UTC{tz_hours:.1f}'
            write_line('{0:18} {1}'.format('Timezone', tz_str))
            write_line()

            # Use the entries processed when the log was loaded. With a time range
            # the entries are collected again: _collect_and_process_entries keeps
            # undated entries in a time range, _get_processed_entries drops them.
            if self._processing_complete and not (start_time or end_time):
                processed_entries = self._get_processed_entries()
            elif getattr(self, 'merge_sources', None):
                processed_entries = self._get_processed_entries(start_time, end_time)
            else:
                processed_entries = self._collect_and_process_entries(logger, start_time, end_time)

            if processed_entries and all(e.time_source in ('uptime', 'invalid') for e in processed_entries) \
                    and any(e.time_source == 'uptime' for e in processed_entries):
                write_line('This log has no dates or times of day. Times are shown as time since the bike was switched on.')
                write_line()

            write_line('Printing {0} of {0} log entries..'.format(len(processed_entries)))
            write_line()
            write_line(' Entry    Time of Log            Level     Event                      Conditions')
            f.write(self.header_divider)

            # Track unknown entries for compatibility with original logic
            unknown_entries = 0
            unknown = []

            def format_structured_value(key, value):
                """Format one structured_data value for text output. Shared
                by format_structured_data below and by its own recursion into
                a list of nested dicts (e.g. charger_info's 'chargers'), so
                the raw_hex/corrupted-span convention applies at any depth
                without each decoder reimplementing it."""
                # The raw_hex key is this repo's one, newly-introduced name
                # for "bytes a decoder never attempted to interpret" (see
                # Gen2's undecoded_hex_display/mark_bytes_corrupted docstring
                # comment); matched by exact key name only; the older,
                # unrelated build_info_suffix_raw_hex field predates this
                # convention and is deliberately left alone.
                if key == 'raw_hex':
                    return Gen2.undecoded_hex_display(bytes.fromhex(value))
                if isinstance(value, list) and value and all(isinstance(v, dict) for v in value):
                    return '[' + '; '.join(format_structured_data(v) for v in value) + ']'
                if isinstance(value, str):
                    return value
                return f"{value}{txt_unit(key, value)}"

            def format_structured_data(structured_data, event=None):
                """Format structured data as readable key-value pairs. A
                raw_hex field renders as a bracketed undecoded-hex tag with
                no separate label; bytes_corrupted/corrupted_byte_count
                (Gen2.mark_bytes_corrupted's real, machine-readable fields)
                collapse into one bracketed corruption tag instead of two
                key-value pairs; corrupted_fields
                (Gen2._withhold_marker_corrupted_fields) collapses into one
                bracketed corruption tag, in the same style, instead of one
                None-valued pair per withheld field. See Gen2's
                standing-convention comment above its undecoded_hex_display/
                corrupted_span_display/mark_bytes_corrupted/
                corrupted_fields_display definitions.

                A field whose value is None for any other reason (a handful
                of decoders emit one when their own source data does not
                apply to this specific entry, e.g. debug_message()'s SOC
                path when the message carries no current reading,
                battery_status()'s precharge_percent outside the one event
                it is meaningful for, or bms_discharge_level()'s mode when
                the byte does not match one of its three known bike states)
                is likewise omitted entirely, the same way a field a decoder
                simply never included would be, rather than printed as the
                literal text "None" or "NoneA"/"NoneV"/etc. once a unit
                suffix is appended. Recurses into nested dicts (e.g.
                charger_info's own chargers list) via format_structured_value,
                so this applies at any depth."""
                if not structured_data:
                    return ""

                corrupted_fields = structured_data.get('corrupted_fields') or []
                formatted_pairs = []
                for key, value in structured_data.items():
                    if key in ('bytes_corrupted', 'corrupted_byte_count', 'corrupted_fields'):
                        continue
                    if key in corrupted_fields:
                        continue
                    if value is None:
                        continue
                    if key == 'raw_hex':
                        formatted_pairs.append(format_structured_value(key, value))
                        continue
                    readable_key = key.replace('_', ' ').title()
                    fixed = TXT_FORMAT_BY_EVENT_KEY.get((event, key))
                    if fixed and isinstance(value, (int, float)) and not isinstance(value, bool):
                        formatted_pairs.append(f"{readable_key}: {format(value, fixed[0])}{fixed[1]}")
                        continue
                    formatted_pairs.append(f"{readable_key}: {format_structured_value(key, value)}")

                if structured_data.get('bytes_corrupted'):
                    formatted_pairs.append(
                        Gen2.corrupted_span_display(structured_data.get('corrupted_byte_count', 0)))
                if corrupted_fields:
                    formatted_pairs.append(Gen2.corrupted_fields_display(corrupted_fields))

                return ", ".join(formatted_pairs)

            # Output processed entries with zero-compatible formatting
            for entry in processed_entries:
                line_prefix = (self.output_line_number_field(entry.entry_number)
                               + self.output_time_field(entry.timestamp)
                               + f'  {entry.log_level:8}')

                # Determine what to show in conditions field
                conditions_display = ""
                if entry.structured_data:
                    # Format structured data as readable key-value pairs
                    conditions_display = format_structured_data(entry.structured_data, entry.event)
                elif entry.conditions:
                    conditions_display = entry.conditions

                if conditions_display:
                    if '???' in conditions_display:
                        u = conditions_display[0]
                        unknown_entries += 1
                        if u not in unknown:
                            unknown.append(u)
                        conditions_display = '???'
                        write_line(
                            line_prefix + '   {message} {conditions}'.format(
                                message=self._event_text(entry), conditions=conditions_display))
                    else:
                        write_line(
                            line_prefix + '   {message:25}  {conditions}'.format(
                                message=self._event_text(entry), conditions=conditions_display))
                elif entry.uninterpreted:
                    # Handle Gen3 format with uninterpreted field
                    output_line = line_prefix + '   {event} [{uninterpreted}]'.format(
                        event=self._event_text(entry),
                        uninterpreted=entry.uninterpreted)
                    if re.match(r'\s+\[', output_line):
                        raise ValueError()
                    write_line(output_line)
                else:
                    write_line(line_prefix + '   {message}'.format(message=self._event_text(entry)))

            write_line()

        # Log statistics (compatibility with original logic)
        if unknown:
            logger.info('%d unknown entries of types %s',
                        unknown_entries,
                        ', '.join(hex(ord(x)) for x in unknown))

        logger.info('Saved to %s', output_file)

    def _get_vin(self):
        """Get VIN from header info, handling various formats"""
        return self.header_info.get('VIN', 'Unknown')

    def __add__(self, other):
        """The merge of two logs of the same board (merge_log_data)."""
        if not isinstance(other, LogData):
            raise TypeError(f"Cannot merge LogData with {type(other).__name__}")
        return merge_log_data([self, other])

    def __iadd__(self, other):
        """a += b: a becomes the merge of a and b (merge_log_data)."""
        return self.__add__(other)

    def __radd__(self, other):
        """Support sum() and other right-hand addition operations"""
        if other == 0:  # sum() starts with 0
            return self
        return other.__add__(self)


class LogMerge:
    """Merge several downloads of the same board into one log (merge_log_data).

    The board's log is a ring buffer, so each download repeats part of the
    one before. Entries are matched across files and kept once:

    - Anchors: entries with a clock time whose stored bytes occur once in
      each file. Of the anchors two files share, the longest run in the same
      order in both is used; an anchor out of that order is not a match.
    - Between two anchors, entries are matched in order from each side
      inward, then the rest by the longest common subsequence. Before the
      first anchor and after the last only the walk from the anchor is used,
      so an entry outside the overlap cannot match a look-alike elsewhere.
    - Two entries match when their stored bytes are the same, or when they
      have the same type and time and every value both copies kept agrees
      (the copies differ only in damage), or when one is a corrupted-entry
      record whose surviving bytes end the other.

    Every entry that matches nothing is kept. Of matched copies the one with
    the least damage is kept: fewest withheld or corrupted values, then the
    best time (clock, rebuilt clock, backfilled, uptime, invalid, none). The
    merged log order keeps each file's own order; the output is sorted as a
    single file is (LogData._collect_and_process_entries), by time with
    undated entries after the dated entry before them, and numbered in the
    merged log order. Files are merged oldest download first whatever their
    argument order, so the result does not depend on it.
    """

    # Matching between two anchors by longest common subsequence, up to this
    # many entry pairs (gap length times gap length); a longer gap uses only
    # the walks from its two anchors.
    GAP_LCS_MAX = 40000
    # A walk from an anchor that meets an entry with no match skips up to
    # this many entries on one side to go on (LogMerge.resync)
    RESYNC_SKIP = 3
    # Shortest run of byte-identical entries that anchors two logs with no clock time at all
    MIN_RUN = 8
    # Structured-data keys that describe damage, not values
    DAMAGE_KEYS = ('corrupted_fields', 'bytes_corrupted', 'corrupted_byte_count', 'raw_hex')
    TIME_RANK = {'clock': 0, 'backfilled': 2, 'uptime': 3, 'invalid': 4, None: 5}

    class Node:
        """One entry of the merged log: its copies [(file index, entry)], the
        copy kept, and the distinct stored bytes of the copies."""
        __slots__ = ('copies', 'kept', 'raws')

        def __init__(self, file_index, entry):
            self.copies = [(file_index, entry)]
            self.kept = (file_index, entry)
            self.raws = {entry.raw_bytes} if entry.raw_bytes is not None else set()

    @staticmethod
    def damage(entry):
        """(value damage, time rank): lower is less damaged."""
        sd = entry.structured_data or {}
        d = len(sd.get('corrupted_fields') or ()) + (1 if sd.get('bytes_corrupted') else 0)
        if entry.frame_repair:
            d += 1
        if entry.text_restored:
            d += len(entry.restored_spans or ()) or 1
        if entry.message_type == 'CORRUPTED':
            d += 100
        t = LogMerge.TIME_RANK.get(entry.time_source, 5)
        if entry.time_source == 'clock' and entry.time_repair:
            t = 1
        return d, t

    @staticmethod
    def is_damaged(entry):
        return LogMerge.damage(entry)[0] > 0

    @staticmethod
    def has_clock_key(entry):
        return entry.raw_bytes is not None and isinstance(entry.raw_timestamp, int) \
            and entry.raw_timestamp >= Gen2.CLOCK_MIN

    @classmethod
    def values_agree(cls, a, b):
        """Same type and time, and every value both copies kept is equal (at least one)."""
        if a.message_type != b.message_type or a.message_type == 'CORRUPTED':
            return False
        time_damaged = lambda e: e.time_repair or e.time_source == 'invalid' or e.raw_timestamp is None
        if a.raw_timestamp != b.raw_timestamp and not (time_damaged(a) or time_damaged(b)):
            return False
        sa, sb = a.structured_data, b.structured_data
        if sa and sb:
            wa = set(sa.get('corrupted_fields') or ())
            wb = set(sb.get('corrupted_fields') or ())
            shared = 0
            for k in (set(sa) | set(sb)) - set(cls.DAMAGE_KEYS):
                if k in wa or k in wb:
                    continue
                va, vb = sa.get(k), sb.get(k)
                if va is None or vb is None:
                    continue
                if va != vb:
                    return False
                shared += 1
            return shared > 0
        if sa or sb:
            return False
        return a.event == b.event and a.conditions == b.conditions

    @classmethod
    def corrupted_fits(cls, c, x):
        """c is a corrupted-entry record (Gen2._marker_corrupted_entry) whose
        surviving bytes are the end of x's bytes, apart from page-marker damage."""
        if c.message_type != 'CORRUPTED' or x.message_type == 'CORRUPTED' or x.raw_bytes is None:
            return False
        tail = (c.structured_data or {}).get('raw_hex')
        if not tail or len(tail) < 8:
            return False
        tail = bytes.fromhex(tail)
        forms = [x.raw_bytes]
        try:
            forms.append(bytes(BinaryTools.unescape_block(x.raw_bytes)))
        except Exception:
            pass
        for raw in forms:
            if len(tail) < len(raw):
                end = raw[len(raw) - len(tail):]
                if end == tail or cls.marker_covered(end, tail):
                    return True
        return False

    @staticmethod
    def marker_covered(a, b):
        """Positions where a and b (equal length) differ, all inside a page
        marker (Gen2.PAGE_MARKER) in one of them, a marker cut off at either
        end included; False when they differ elsewhere or not at all."""
        marker = Gen2.PAGE_MARKER
        n = len(a)
        covered = bytearray(n)
        for x in (a, b):
            pos = x.find(marker)
            while pos >= 0:
                covered[pos:pos + 4] = b'\x01' * len(covered[pos:pos + 4])
                pos = x.find(marker, pos + 1)
            for r in (2, 3):
                if r <= n and x[:r] == marker[4 - r:]:
                    covered[:r] = b'\x01' * r
                if r <= n and x[n - r:] == marker[:r]:
                    covered[n - r:] = b'\x01' * r
        differ = False
        for k in range(n):
            if a[k] != b[k]:
                if not covered[k]:
                    return False
                differ = True
        return differ

    # Bytes that show a page marker in an entry, whole or cut off at either end
    MARKER_STARTS = (b'\xf0\xff\x00', b'\xff\x00')
    MARKER_ENDS = (b'\x00\xf0\xff', b'\x00\xf0')

    @classmethod
    def shows_marker(cls, x):
        return Gen2.PAGE_MARKER in x or x.startswith(cls.MARKER_STARTS) or x.endswith(cls.MARKER_ENDS)

    @classmethod
    def marker_damage_only(cls, a, b):
        """a and b are the same stored entry with page-marker damage in one
        or both: equal outside the marker's bytes, or one the other without
        the first 1 to 3 bytes the marker wiped (Gen2.stamp_wiped_length)."""
        if a is None or b is None or a == b or abs(len(a) - len(b)) > 3:
            return False
        if not (cls.shows_marker(a) or cls.shows_marker(b) or len(a) != len(b)):
            return False
        if len(a) == len(b):
            return cls.marker_covered(a, b)
        short, long_ = (a, b) if len(a) < len(b) else (b, a)
        cut = len(long_) - len(short)
        if cut > 3 or len(short) < 6:
            return False
        rest = long_[cut:]
        return rest == short or cls.marker_covered(rest, short)

    @staticmethod
    def same_content(a, b):
        """Entries with no stored bytes (rebuilt from a gap) that read the same."""
        return a.raw_bytes is None and b.raw_bytes is None and a.message_type == b.message_type \
            and a.raw_timestamp == b.raw_timestamp and a.event == b.event and a.conditions == b.conditions \
            and a.structured_data == b.structured_data

    @classmethod
    def match_kind(cls, node, entry):
        """How entry matches node: 'bytes', 'content', 'marker', 'values',
        'corrupted' or None."""
        raw = entry.raw_bytes
        if raw is not None and raw in node.raws:
            return 'bytes'
        kept = node.kept[1]
        if raw is None:
            if any(cls.same_content(e, entry) for _f, e in node.copies):
                return 'content'
        elif any(cls.marker_damage_only(r, raw) for r in node.raws):
            return 'marker'
        if cls.values_agree(kept, entry):
            return 'values'
        if cls.corrupted_fits(kept, entry) or cls.corrupted_fits(entry, kept):
            return 'corrupted'
        return None

    @staticmethod
    def longest_increasing(pairs):
        """The longest subsequence of pairs (sorted by the first item) whose second items increase."""
        if not pairs:
            return []
        tails, tail_at, prev = [], [], [None] * len(pairs)
        for k, (_a, b) in enumerate(pairs):
            j = bisect.bisect_left(tails, b)
            if j == len(tails):
                tails.append(b)
                tail_at.append(k)
            else:
                tails[j] = b
                tail_at[j] = k
            prev[k] = tail_at[j - 1] if j else None
        out, k = [], tail_at[-1]
        while k is not None:
            out.append(pairs[k])
            k = prev[k]
        return out[::-1]

    @classmethod
    def align(cls, nodes, entries, stats=None):
        """For the merged log so far (nodes) against one more file (entries,
        in log order): the matches in order, [(node index, entry index, kind)],
        and the matches out of that order, in the same form. An
        anchor out of order is still the same entry (its bytes, with a clock
        time, occur once in each); in a legacy log it is usually the newest
        entry, stored where the ring buffer wraps."""
        node_keys = collections.Counter()
        clocked = [cls.has_clock_key(node.kept[1]) for node in nodes]
        for node, clock in zip(nodes, clocked):
            if clock:
                node_keys.update(node.raws)
        node_at = {}
        for i, node in enumerate(nodes):
            if clocked[i]:
                for k in node.raws:
                    if node_keys[k] == 1:
                        node_at[k] = i
        entry_keys = collections.Counter(e.raw_bytes for e in entries if cls.has_clock_key(e))
        candidates = sorted((node_at[e.raw_bytes], j) for j, e in enumerate(entries)
                            if cls.has_clock_key(e) and entry_keys[e.raw_bytes] == 1 and e.raw_bytes in node_at)
        anchors = cls.longest_increasing(candidates)
        in_order = set(anchors)
        out_of_order = [c for c in candidates if c not in in_order]
        if not anchors and not any(clocked) and not any(cls.has_clock_key(e) for e in entries):
            # Logs with no clock times at all: runs of at least MIN_RUN
            # entries with the same bytes in the same order anchor instead
            a_keys = [n.kept[1].raw_bytes if n.kept[1].raw_bytes is not None else object() for n in nodes]
            b_keys = [e.raw_bytes if e.raw_bytes is not None else object() for e in entries]
            sm = difflib.SequenceMatcher(None, a_keys, b_keys, autojunk=False)
            anchors = [(blk.a + k, blk.b + k) for blk in sm.get_matching_blocks() if blk.size >= cls.MIN_RUN
                       for k in range(blk.size)]
            if stats is not None and anchors:
                stats['run_anchored'] += 1
        if stats is not None:
            stats['anchors'] += len(anchors)
            stats['anchors_out_of_order'] += len(out_of_order)

        matched = []
        bounds = [(-1, -1)] + anchors + [(len(nodes), len(entries))]
        for (a_i, a_j), (b_i, b_j) in zip(bounds, bounds[1:]):
            lead, trail = (a_i, a_j) == (-1, -1), (b_i, b_j) == (len(nodes), len(entries))
            gap = []
            i, j = a_i + 1, a_j + 1
            hi_i, hi_j = b_i - 1, b_j - 1
            if not (lead and trail):
                if not lead:
                    # forward from the anchor before the gap
                    while i <= hi_i and j <= hi_j:
                        kind = cls.match_kind(nodes[i], entries[j])
                        if kind is None:
                            step = cls.resync(nodes, entries, i, j, 1, (i, j), (hi_i, hi_j))
                            if step is None:
                                break
                            i, j = step
                            continue
                        gap.append((i, j, kind))
                        i += 1
                        j += 1
                back = []
                if not trail:
                    # backward from the anchor after the gap
                    while hi_i >= i and hi_j >= j:
                        kind = cls.match_kind(nodes[hi_i], entries[hi_j])
                        if kind is None:
                            step = cls.resync(nodes, entries, hi_i, hi_j, -1, (i, j), (hi_i, hi_j))
                            if step is None:
                                break
                            hi_i, hi_j = step
                            continue
                        back.append((hi_i, hi_j, kind))
                        hi_i -= 1
                        hi_j -= 1
                if not lead and not trail and hi_i >= i and hi_j >= j:
                    n, m = hi_i - i + 1, hi_j - j + 1
                    if n * m <= cls.GAP_LCS_MAX:
                        gap.extend(cls.lcs(nodes, entries, i, j, n, m))
                    elif stats is not None:
                        stats['gaps_too_long'] += 1
                gap.extend(back[::-1])
            if stats is not None:
                left_n = (b_i - a_i - 1) - len(gap)
                left_m = (b_j - a_j - 1) - len(gap)
                if left_n and left_m:
                    stats['gap_left_both' + ('_edge' if lead or trail else '')] += min(left_n, left_m)
            matched.extend(gap)
            if b_i < len(nodes):
                matched.append((b_i, b_j, 'bytes'))
        used_i = {i for i, _j, _k in matched}
        used_j = {j for _i, j, _k in matched}
        out_of_order = [(i, j, 'bytes') for i, j in out_of_order if i not in used_i and j not in used_j]
        used_i.update(i for i, _j, _k in out_of_order)
        used_j.update(j for _i, j, _k in out_of_order)
        # Entries still unmatched that have the bytes, with a clock time, of
        # entries still unmatched in the other side are the same entries in
        # another place: a legacy log can hold a stale copy of an older block
        # of the ring buffer, at a different place in each download, or hold
        # a block more than once. Copies with the same bytes pair in log
        # order. The unmatched neighbours of every match out of order that
        # match go with it.
        node_left = collections.defaultdict(list)
        for i, node in enumerate(nodes):
            if i not in used_i and clocked[i]:
                for k in node.raws:
                    node_left[k].append(i)
        entry_left = collections.defaultdict(list)
        for j, e in enumerate(entries):
            if j not in used_j and cls.has_clock_key(e) and e.raw_bytes in node_left:
                entry_left[e.raw_bytes].append(j)
        extra = []
        for k, js in entry_left.items():
            free = [i for i in node_left[k] if i not in used_i]
            for i, j in zip(free, js):
                extra.append((i, j, 'bytes'))
                used_i.add(i)
                used_j.add(j)
        for i, j, _k in out_of_order + list(extra):
            for step in (1, -1):
                a, b = i + step, j + step
                while 0 <= a < len(nodes) and 0 <= b < len(entries) and a not in used_i and b not in used_j:
                    kind = cls.match_kind(nodes[a], entries[b])
                    if kind is None:
                        break
                    extra.append((a, b, kind))
                    used_i.add(a)
                    used_j.add(b)
                    a += step
                    b += step
        if stats is not None:
            stats['matched_out_of_order'] += len(out_of_order)
            stats['matched_elsewhere'] += len(extra)
        return matched, out_of_order + extra

    @classmethod
    def resync(cls, nodes, entries, i, j, step, lo, hi):
        """Where a walk that stopped at (i, j) goes on: the nearest pair up to
        RESYNC_SKIP entries further on one side that matches by its bytes
        with a clock time, or else matches with the pair after it matching
        too (or the gap ending); None if there is none."""
        inside = lambda a, b: lo[0] <= a <= hi[0] and lo[1] <= b <= hi[1]
        for skip in range(1, cls.RESYNC_SKIP + 1):
            for a, b in ((i + skip * step, j), (i, j + skip * step)):
                if not inside(a, b):
                    continue
                kind = cls.match_kind(nodes[a], entries[b])
                if kind is None:
                    continue
                if kind in ('bytes', 'marker', 'content') and cls.has_clock_key(entries[b]):
                    return a, b
                na, nb = a + step, b + step
                if not inside(na, nb) or cls.match_kind(nodes[na], entries[nb]) is not None:
                    return a, b
        return None

    @classmethod
    def lcs(cls, nodes, entries, i0, j0, n, m):
        kinds = [[cls.match_kind(nodes[i0 + a], entries[j0 + b]) for b in range(m)] for a in range(n)]
        length = [[0] * (m + 1) for _ in range(n + 1)]
        for a in range(n - 1, -1, -1):
            row, below = length[a], length[a + 1]
            for b in range(m - 1, -1, -1):
                if kinds[a][b] is not None:
                    row[b] = below[b + 1] + 1
                else:
                    row[b] = max(below[b], row[b + 1])
        out, a, b = [], 0, 0
        while a < n and b < m:
            if kinds[a][b] is not None and length[a][b] == length[a + 1][b + 1] + 1:
                out.append((i0 + a, j0 + b, kinds[a][b]))
                a += 1
                b += 1
            elif length[a + 1][b] >= length[a][b + 1]:
                a += 1
            else:
                b += 1
        return out

    @classmethod
    def merge(cls, files, stats=None):
        """files: [(file index, [ProcessedLogEntry, ...] in log order)], oldest
        download first. Returns the nodes in merged log order."""
        nodes = []
        for file_index, entries in files:
            if not nodes:
                nodes = [cls.Node(file_index, e) for e in entries]
                continue
            pairs, out_of_order = cls.align(nodes, entries, stats)
            elsewhere = {ej for _ni, ej, _kind in out_of_order}
            out, i, j = [], 0, 0
            for ni, ej, kind in pairs + [(len(nodes), len(entries), None)]:
                out.extend(nodes[i:ni])
                out.extend(cls.Node(file_index, entries[k]) for k in range(j, ej) if k not in elsewhere)
                if kind is not None:
                    cls.add_copy(nodes[ni], file_index, entries[ej], kind, stats)
                    out.append(nodes[ni])
                i, j = ni + 1, ej + 1
            for ni, ej, kind in out_of_order:
                cls.add_copy(nodes[ni], file_index, entries[ej], kind, stats)
            nodes = out
        return nodes

    @classmethod
    def add_copy(cls, node, file_index, new, kind, stats):
        if stats is not None:
            cls.count_match(stats, node, new, kind)
        node.copies.append((file_index, new))
        if new.raw_bytes is not None:
            node.raws.add(new.raw_bytes)
        if cls.damage(new) < cls.damage(node.kept[1]):
            node.kept = (file_index, new)

    @classmethod
    def count_match(cls, stats, node, new, kind):
        stats['matched'] += 1
        if kind == 'bytes':
            same = next(e for _f, e in node.copies if e.raw_bytes == new.raw_bytes)
            if (same.timestamp, same.time_source) == (new.timestamp, new.time_source):
                stats['match_bytes_same_time'] += 1
            else:
                stats['match_bytes_time_differs'] += 1
                stats['match_bytes_time_differs %s>%s' % (same.time_source, new.time_source)] += 1
        else:
            stats['match_' + kind] += 1

    @staticmethod
    def output_order(nodes):
        """Indices of nodes in output order: the single-file sort (newest first)."""
        def key(k):
            anchor, dated, _idx = nodes[k].kept[1].order_key
            return (-anchor, 1, k) if dated else (-anchor, 0, -k)
        return sorted(range(len(nodes)), key=key)



def merge_log_data(logs, stats=None):
    """One LogData holding the merge of logs (LogData objects in argument
    order; a merged one counts as the files it was made from).

    The files must be the same board: the same VIN (from the header, or a
    check-digit-valid VIN in the file name), the same platform and the same
    board type (MBB or BMS); BMS files must also give a BMS or pack serial.
    Files of more than one battery serial merge only when the records show
    one pack replacing the other (battery_serial_change), so two packs of
    one bike never merge. Otherwise MergeRefusedError (MismatchingVinError
    for two VINs) is raised.

    The result's header is the newest download's, with values it lacks
    filled from the others; log_info.source_files lists every input file
    (name, entry count, time span, and its own serial, pack serial,
    firmware and board revision and model), and every entry names its source_file
    (an index into that list), its source_entry_number in that file and,
    as matched_in, the [source_file, entry number] of each copy of it in
    the other files. Entries are merged by LogMerge."""
    singles = []
    for log in logs:
        singles.extend(log.merge_sources if getattr(log, 'merge_sources', None) else [log])
    check_same_board(singles)

    def newest(log):
        dated = [e.sort_timestamp for e in log._get_processed_entries()
                 if e.sort_timestamp and e.time_source in ('clock', 'backfilled')]
        return (max(dated) if dated else float('-inf'), min(dated) if dated else float('-inf'),
                len(log._get_processed_entries()), hashlib.sha1(bytes(log.log_file.raw())).hexdigest())
    order = sorted(range(len(singles)), key=lambda k: (newest(singles[k]), k))
    files = [(k, sorted(singles[k]._get_processed_entries(), key=lambda e: e.log_index)) for k in order]
    nodes = LogMerge.merge(files, stats)

    base = singles[order[-1]]
    merged = copy.copy(base)
    merged.merge_sources = singles
    # the board type and platform check_same_board settled for every file
    merged.merged_identity = {key: singles[0].settled_identity()[key] for key in ('board', 'platform')}
    merged.header_info = OrderedDict(base.header_info)
    for k in reversed(order[:-1]):
        for key, value in singles[k].header_info.items():
            if merged.header_info.get(key, 'Unknown') == 'Unknown' and value != 'Unknown':
                merged.header_info[key] = value
    sources = [getattr(s, 'vin_source', None) for s in singles]
    merged.vin_source = 'header' if 'header' in sources else 'filename'
    if merged.vin_source == 'header':
        merged.header_info['VIN'] = next(s.header_info['VIN'] for s in singles if s.vin_source == 'header')
    merged.header_json_fields = OrderedDict(getattr(base, 'header_json_fields', {}))

    source_files = []
    for s in singles:
        entries = s._get_processed_entries()
        shown = [e.timestamp for e in sorted(entries, key=lambda e: e.sort_timestamp or 0)
                 if e.sort_timestamp and e.time_source in ('clock', 'backfilled')]
        info = {'name': os.path.basename(s.log_file.file_path), 'entries': len(entries),
                'first_timestamp': shown[0] if shown else None, 'last_timestamp': shown[-1] if shown else None}
        # each file's own header, as its single-file output gives it, so that
        # a replaced board or pack and firmware updates show file by file
        li = s.log_info_fields()
        info['serial'] = li['bms_serial_number'] if s.settled_identity()['board'] == LogFile.log_type_bms else li['serial_number']
        if li.get('pack_serial_number') not in (None, '', 'Unknown'):
            info['pack_serial'] = li['pack_serial_number']
        for key in ('firmware_rev', 'board_rev', 'model'):
            info[key] = li[key]
        page_stats = getattr(s, 'header_json_fields', {}).get('page_stats')
        if page_stats is not None:
            info['page_stats'] = page_stats
        source_files.append(info)
    merged.source_files = source_files

    # The merged log is numbered along its time line, oldest entry first:
    # the order of the merged entries is not any one file's stored order,
    # so the numbers give the order the entries were written in. Entries
    # with the same time keep their order in the log, as do the entries
    # without a clock time that follow a dated one.
    shown = LogMerge.output_order(nodes)
    written = sorted(range(len(nodes)), key=lambda k: (nodes[k].kept[1].order_key[0],
                                                      0 if nodes[k].kept[1].order_key[1] else 1, k))
    position = {k: p + 1 for p, k in enumerate(written)}
    number = {}
    for k, node in enumerate(nodes):
        for f, e in node.copies:
            number[(f, e.entry_number)] = position[k]
    out = []
    for k in shown:
        node = nodes[k]
        f, e = node.kept
        follows = e.follows_entry_number
        out.append(dataclasses.replace(
            e, entry_number=position[k],
            follows_entry_number=number.get((f, follows)) if follows is not None else None,
            source_file=f, source_entry_number=e.entry_number,
            matched_in=sorted([g, c.entry_number] for g, c in node.copies if g != f) or None))
    merged._processed_entries = out
    merged._processing_complete = True
    merged.entries_count = len(out)
    if stats is not None:
        # unmatched entries from different files that would match: missed
        # matches, counted as the entries beyond those of the file with most
        alone = collections.defaultdict(list)
        for n in nodes:
            if len(n.copies) == 1 and isinstance(n.kept[1].raw_timestamp, int) \
                    and n.kept[1].raw_timestamp >= Gen2.CLOCK_MIN:
                alone[(n.kept[1].message_type, n.kept[1].raw_timestamp)].append(n)
        for group in alone.values():
            files = collections.Counter(n.kept[0] for n in group)
            if len(files) < 2:
                continue
            would = {id(n) for x, y in itertools.combinations(group, 2)
                     if x.kept[0] != y.kept[0] and LogMerge.match_kind(x, y.kept[1])
                     for n in (x, y)}
            hits = collections.Counter(n.kept[0] for n in group if id(n) in would)
            if hits:
                stats['missed_lookalikes'] += sum(hits.values()) - max(hits.values())
        stats['nodes'] = len(nodes)
        stats['nodes_with_copies'] = sum(1 for n in nodes if len(n.copies) > 1)
        for n in nodes:
            if len(n.copies) > 1:
                dmg = [LogMerge.is_damaged(e) for _f, e in n.copies]
                if any(dmg) and not LogMerge.is_damaged(n.kept[1]):
                    stats['repaired_nodes'] += 1
                    stats['repaired_copies'] += sum(dmg)
                    for _f, e in n.copies:
                        sd = e.structured_data or {}
                        if e.message_type == 'CORRUPTED':
                            stats['repaired corrupted record'] += 1
                        elif sd.get('corrupted_fields'):
                            stats['repaired withheld values'] += 1
                            stats['repaired withheld fields'] += len(sd['corrupted_fields'])
                        elif sd.get('bytes_corrupted'):
                            stats['repaired corrupted bytes'] += 1
                        elif e.frame_repair:
                            stats['repaired wiped frame'] += 1
                        elif e.text_restored:
                            stats['repaired restored text'] += 1
                elif any(dmg) and LogMerge.damage(n.kept[1]) < max(LogMerge.damage(e) for _f, e in n.copies):
                    stats['less_damaged_nodes'] += 1
                elif all(dmg):
                    stats['damaged_all_copies'] += 1
    return merged


_pack_slot_name_re = re.compile(r'bms(?:d)?([0-9])?(?![0-9])', re.IGNORECASE)
_pack_slot_gen3_re = re.compile(r'[A-HJ-NPR-Z0-9]{17}[_-]1([0-9])$', re.IGNORECASE)


def pack_slot_from_name(name, platform):
    """The pack a battery file's name says it is from, 0 for the first pack,
    or None when the name does not say. Legacy names give BMS, BMS0 or BmsD0
    for the first pack and BMS1 or BmsD1 for the second; Gen3 names give BMS,
    BMS1 or <VIN>_10 for the first and BMS2 or <VIN>_11 for the second."""
    stem = re.sub(r'\.bin$', '', os.path.basename(name or ''), flags=re.IGNORECASE)
    if platform == 'gen3':
        m = _pack_slot_gen3_re.search(stem)
        if m:
            return int(m.group(1))
    m = _pack_slot_name_re.search(stem)
    if not m:
        return None
    if platform == 'gen3':
        return int(m.group(1)) - 1 if m.group(1) else 0
    return int(m.group(1)) if m.group(1) else 0


def battery_serial_change(files):
    """How battery files of one bike that show more than one serial relate:
    ('two packs', why), ('unclear', why) or ('replacement', why).

    files: [(name, board_identity, log)], every one giving a BMS or pack
    serial. Files are one serial when they give the same BMS serial, or when
    one gives no BMS serial and they give the same pack serial. Two packs at
    once: the file names mark two packs, or the clock times of two serials
    overlap. A replacement: the clock times of each serial (entries with a
    clock time only) all come after those of the serial before it, from a
    later day on, so that the files by date show one serial and then the
    next, never back. Anything else is unclear."""
    platform = files[0][1]['platform']
    groups = []
    for f in files:
        _n, i, _l = f
        joined = [g for g in groups if any((i['bms_serial'] and i['bms_serial'] == o['bms_serial'])
                                           or ((not i['bms_serial'] or not o['bms_serial'])
                                               and i['pack_serial'] and i['pack_serial'] == o['pack_serial'])
                                           for _m, o, _k in g)]
        for g in joined:
            groups.remove(g)
        groups.append(sum(joined, []) + [f])
    if len(groups) == 1:
        return 'one serial', ''
    slots = sorted({pack_slot_from_name(n, platform) for n, _i, _l in files} - {None})
    if len(slots) > 1:
        return 'two packs', 'the file names mark pack %s' % ' and pack '.join(str(s + 1) for s in slots)

    def label(g):
        return '/'.join(sorted({i['bms_serial'] or i['pack_serial'] for _n, i, _l in g}))

    def day(t):
        return datetime.fromtimestamp(t, timezone.utc).strftime('%Y-%m-%d')
    spans = []
    for g in groups:
        times = [e.sort_timestamp for _n, _i, log in g for e in log._get_processed_entries()
                 if e.time_source == 'clock' and e.sort_timestamp]
        spans.append((min(times), max(times)) if times else None)
    for a in range(len(groups)):
        for b in range(a + 1, len(groups)):
            x, y = spans[a], spans[b]
            if x and y and x[0] <= y[1] and y[0] <= x[1]:
                return 'two packs', 'serials %s (%s to %s) and %s (%s to %s) log at the same time' % (
                    label(groups[a]), day(x[0]), day(x[1]), label(groups[b]), day(y[0]), day(y[1]))
    if None in spans:
        return 'unclear', 'serial %s has no clock times to compare' % ', '.join(
            label(g) for g, sp in zip(groups, spans) if sp is None)
    order = sorted(range(len(groups)), key=lambda k: spans[k][0])
    for a, b in zip(order, order[1:]):
        if day(spans[a][1]) >= day(spans[b][0]):
            return 'unclear', 'serial %s ends and serial %s starts on the same day (%s)' % (
                label(groups[a]), label(groups[b]), day(spans[b][0]))
    dated = sorted((max(e.sort_timestamp for e in log._get_processed_entries()
                        if e.time_source == 'clock' and e.sort_timestamp), k)
                   for k, g in enumerate(groups) for _n, _i, log in g
                   if any(e.time_source == 'clock' and e.sort_timestamp for e in log._get_processed_entries()))
    runs = [k for p, (_t, k) in enumerate(dated) if p == 0 or dated[p - 1][1] != k]
    if len(runs) != len(set(runs)):
        return 'unclear', 'the files by date go back and forth between the serials'
    return 'replacement', ' then '.join('%s (%s to %s)' % (label(groups[k]), day(spans[k][0]), day(spans[k][1]))
                                        for k in order)


def check_same_board(logs):
    """Raise MergeRefusedError unless logs are all the same board (merge_log_data)."""
    ids = [(os.path.basename(log.log_file.file_path), log.board_identity()) for log in logs]
    for name, i in ids:
        if i['vin'] is None:
            raise MergeRefusedError('Cannot merge %s: it has no VIN in its header and no valid VIN in its name, '
                                    'so it cannot be shown to be the same bike' % name)
        if i['unclear']:
            raise MergeRefusedError('Cannot merge %s: what it holds is unclear, its records disagree (%s)'
                                    % (name, i['unclear']))
        if i['board'] not in (LogFile.log_type_mbb, LogFile.log_type_bms):
            raise MergeRefusedError('Cannot merge %s: its board type (MBB or BMS) is unknown; its header, its '
                                    'entry types, its layout and its file name do not say' % name)
        if i['platform'] is None:
            raise MergeRefusedError('Cannot merge %s: its platform (legacy or Gen3) is unknown; its header, its '
                                    'entry types and its layout do not say' % name)
    first_name, first = ids[0]
    for name, i in ids[1:]:
        if i['vin'] != first['vin']:
            raise MismatchingVinError(first['vin'], i['vin'])
        for key, what in (('board', 'board type'), ('platform', 'platform')):
            if i[key] != first[key]:
                raise MergeRefusedError('Cannot merge %s (%s %s) with %s (%s %s): not the same board'
                                        % (first_name, what, first[key], name, what, i[key]))
    if first['board'] != LogFile.log_type_bms:
        return
    for name, i in ids:
        if i['bms_serial'] is None and i['pack_serial'] is None:
            raise MergeRefusedError('Cannot merge %s: it gives no BMS or pack serial, so its pack cannot be told '
                                    'apart from another pack of the same bike' % name)
    if len({i['bms_serial'] for _n, i in ids} - {None}) and len({i['pack_serial'] for _n, i in ids} - {None}) \
            and any(i['bms_serial'] is None for _n, i in ids) and any(i['pack_serial'] is None for _n, i in ids) \
            and not any(i['bms_serial'] is not None and i['pack_serial'] is not None for _n, i in ids):
        raise MergeRefusedError('Cannot merge: some files give only a BMS serial and others only a pack '
                                'serial, so they cannot be shown to be the same pack')
    by_bms = collections.defaultdict(set)
    for _n, i in ids:
        if i['bms_serial'] is not None and i['pack_serial'] is not None:
            by_bms[i['bms_serial']].add(i['pack_serial'])
    for bms, packs in sorted(by_bms.items()):
        if len(packs) > 1:
            raise MergeRefusedError('Cannot merge: files with BMS serial %s give different pack serials (%s), '
                                    'so it is unclear which pack they are from' % (bms, ', '.join(sorted(packs))))
    # A bike's battery can be replaced: files of more than one serial merge
    # when the records show one serial after the other. Two packs logging at
    # the same time never merge.
    verdict, why = battery_serial_change([(n, i, log) for (n, i), log in zip(ids, logs)])
    if verdict == 'two packs':
        raise MergeRefusedError('Cannot merge: these are two packs of one bike, logging at the same time '
                                '(%s)' % why)
    if verdict == 'unclear':
        raise MergeRefusedError('Cannot merge: the files give different battery serials and the records do not '
                                'show one pack replacing the other (%s)' % why)


def parse_log(bin_file: str, output_file: str, tz_code=None, verbosity_level=1, verbose=None, logger=None, output_format='txt', start_time=None, end_time=None, unnest=False):
    """
    Parse a Zero binary log file into a human readable text file
    """
    # Handle backward compatibility for verbose parameter
    if verbose is not None:
        verbosity_level = 2 if verbose else 1

    if not logger:
        logger = console_logger(bin_file, verbosity_level=verbosity_level)
    logger.info('Parsing %s', bin_file)

    timezone_offset = get_timezone_offset(tz_code)

    log = LogFile(bin_file)
    log_data = LogData(log, timezone_offset=timezone_offset, verbosity_level=verbosity_level)
    log_data.require_zero_log()

    if output_format.lower() in ['csv', 'tsv']:
        # Generate CSV/TSV output
        log_data.emit_tabular_decoding(output_file, out_format=output_format.lower(), start_time=start_time, end_time=end_time, unnest=unnest)
    elif output_format.lower() == 'json':
        # Generate JSON output
        log_data.emit_json_decoding(output_file, start_time=start_time, end_time=end_time)
    elif output_format.lower() == 'txt':
        # Generate standard text output
        if log_data.has_official_output_reference():
            log_data.emit_zero_compatible_decoding(output_file, start_time=start_time, end_time=end_time)
        else:
            log_data.emit_tabular_decoding(output_file, start_time=start_time, end_time=end_time, unnest=unnest)
            log_data.emit_zero_compatible_decoding(output_file, start_time=start_time, end_time=end_time)
    else:
        # Default to text format for unknown formats
        if log_data.has_official_output_reference():
            log_data.emit_zero_compatible_decoding(output_file, start_time=start_time, end_time=end_time)
        else:
            log_data.emit_tabular_decoding(output_file, start_time=start_time, end_time=end_time, unnest=unnest)
            log_data.emit_zero_compatible_decoding(output_file, start_time=start_time, end_time=end_time)


def default_parsed_output_for(bin_file_path: str):
    return os.path.splitext(bin_file_path)[0] + '.txt'


def is_log_file_path(file_path: str):
    return file_path.endswith('.bin')


def console_logger(name: str, verbosity_level=1, verbose=None):
    # Handle backward compatibility for verbose parameter
    if verbose is not None:
        verbosity_level = 2 if verbose else 1

    # Map verbosity levels to logging levels
    level_map = {
        0: logging.ERROR,    # Quiet - only errors
        1: logging.INFO,     # Normal - info and above
        2: logging.DEBUG,    # Verbose - debug and above
        3: logging.DEBUG,    # Very verbose - same as verbose for logging
        4: logging.DEBUG     # Debug - same as verbose for logging
    }

    log_level = level_map.get(verbosity_level, logging.INFO)
    logger = logging.Logger(name, level=log_level)
    logger_formatter = logging.Formatter('%(asctime)s [%(name)s] [%(levelname)s] %(message)s')
    logger_handler = logging.StreamHandler()
    logger_handler.setFormatter(logger_formatter)
    logger.addHandler(logger_handler)
    return logger


def logger_for_input(bin_file):
    return logging.getLogger(bin_file)


def generate_merged_output_name(bin_files, output_format='txt', vin=None):
    """Output file name for a merge of bin_files: <VIN>_merged_<N>files_<time>.<format>.
    vin is the merged log's VIN (from a header, or a valid VIN in a file
    name); without it, the valid VIN every file name holds, else Unknown."""
    from datetime import datetime

    if not vin:
        vins = {filename_vin(os.path.basename(f)) for f in bin_files}
        vin = vins.pop() if len(vins) == 1 and None not in vins else None
    timestamp = datetime.now().strftime('%Y%m%d_%H%M')
    return f"{vin or 'Unknown'}_merged_{len(bin_files)}files_{timestamp}.{output_format}"


def parse_multiple_logs(bin_files, output_file, tz_code=None, verbosity_level=1, verbose=None, logger=None, output_format='txt', start_time=None, end_time=None, unnest=False):
    """
    Parse several downloads of the same board and write them as one log
    (merge_log_data). Raises MergeRefusedError, writing nothing, when a file
    cannot be read or the files are not the same board.

    Args:
        bin_files: List of binary log file paths
        output_file: Output filename for merged result; None names it
            generate_merged_output_name(bin_files, output_format, merged VIN)
        tz_code: Timezone offset
        verbose: Enable verbose logging
        logger: Logger instance
        output_format: Output format (txt, csv, tsv, json)
    Returns the output file name.
    """
    # Handle backward compatibility for verbose parameter
    if verbose is not None:
        verbosity_level = 2 if verbose else 1

    if not logger:
        logger = console_logger(' + '.join(bin_files), verbosity_level=verbosity_level)

    logger.info('Multi-file parsing: %d files', len(bin_files))

    # Validate all files exist and are readable
    for bin_file in bin_files:
        if not os.path.exists(bin_file):
            raise FileNotFoundError(f"Log file not found: {bin_file}")
        if not is_log_file_path(bin_file):
            logger.warning(f"File may not be a valid log file: {bin_file}")

    timezone_offset = get_timezone_offset(tz_code)
    logs = []
    for i, bin_file in enumerate(bin_files):
        logger.info('[%d/%d] Processing %s', i + 1, len(bin_files), bin_file)
        try:
            log_data = LogData(LogFile(bin_file, logger=logger), timezone_offset=timezone_offset,
                               verbosity_level=verbosity_level)
            log_data.require_zero_log()
        except Exception as e:
            raise MergeRefusedError('Cannot merge: %s cannot be read (%s)' % (os.path.basename(bin_file), e)) from e
        logs.append(log_data)

    merged_log_data = merge_log_data(logs)
    logger.info('Merged %d files: %d entries', len(bin_files), merged_log_data.entries_count)
    if output_file is None:
        output_file = generate_merged_output_name(bin_files, output_format.lower(),
                                                  vin=merged_log_data.header_info.get('VIN'))

    # Output merged result
    logger.info('Writing merged log to %s', output_file)

    if output_format.lower() in ['csv', 'tsv']:
        # Generate CSV/TSV output
        merged_log_data.emit_tabular_decoding(output_file, out_format=output_format.lower(), start_time=start_time, end_time=end_time, unnest=unnest)
    elif output_format.lower() == 'json':
        # Generate JSON output
        merged_log_data.emit_json_decoding(output_file, start_time=start_time, end_time=end_time)
    elif output_format.lower() == 'txt':
        # Generate standard text output
        if merged_log_data.has_official_output_reference():
            merged_log_data.emit_zero_compatible_decoding(output_file, start_time=start_time, end_time=end_time)
        else:
            merged_log_data.emit_tabular_decoding(output_file, start_time=start_time, end_time=end_time, unnest=unnest)
            merged_log_data.emit_zero_compatible_decoding(output_file, start_time=start_time, end_time=end_time)
    else:
        # Default to text format for unknown formats
        if merged_log_data.has_official_output_reference():
            merged_log_data.emit_zero_compatible_decoding(output_file, start_time=start_time, end_time=end_time)
        else:
            merged_log_data.emit_tabular_decoding(output_file, start_time=start_time, end_time=end_time, unnest=unnest)
            merged_log_data.emit_zero_compatible_decoding(output_file, start_time=start_time, end_time=end_time)

    logger.info('Multi-file parsing completed: %s', output_file)
    return output_file


def main():
    import argparse
    parser = argparse.ArgumentParser(
        description='Parse Zero Motorcycle binary log files. Supports single or multiple files with smart merging.',
        epilog='For interactive plotting, use: zero-plotting <input_files>')
    parser.add_argument('bin_files', nargs='+', help='Zero *.bin log file(s) to decode. Multiple files will be intelligently merged.')
    parser.add_argument('--timezone', help='Timezone offset in hours from UTC (e.g., -8 for PST, +1 for CET) or timezone name (e.g., "Europe/Berlin", "US/Pacific"). Defaults to local system timezone.')
    parser.add_argument('-o', '--output', help='decoded log filename (auto-generated if not specified)')
    parser.add_argument('-f', '--format', choices=['txt', 'csv', 'tsv', 'json'], default='txt',
                       help='Output format: txt (default), csv, tsv, or json')
    parser.add_argument('--unnest', action='store_true',
                       help='For CSV/TSV formats: expand structured data into separate rows with condition_key and condition_value columns')
    parser.add_argument('--start', help='Filter entries after this time (e.g., "June 2025", "2025-06-15", "last month")')
    parser.add_argument('--end', help='Filter entries before this time (e.g., "June 2025", "2025-06-15", "last month")')
    parser.add_argument('--start-end', help='Filter entries within this period (e.g., "June 2025" sets both start and end boundaries automatically)')
    parser.add_argument('-v', '--verbose', action='count', default=1, help='Increase verbosity level (-v, -vv, -vvv for levels 2, 3, 4)')
    parser.add_argument('-q', '--quiet', action='store_true', help='Quiet mode (verbosity level 0)')
    args = parser.parse_args()

    # Calculate verbosity level
    if args.quiet:
        verbosity_level = 0
    else:
        verbosity_level = args.verbose

    # Handle single vs multiple files
    bin_files = args.bin_files
    tz_code = args.timezone
    output_format = args.format

    # Parse time filtering parameters
    start_time = None
    end_time = None

    # Handle --start-end shorthand
    if args.start_end:
        if args.start or args.end:
            parser.error("--start-end cannot be used with --start or --end")
        try:
            # Try to import time parsing utilities
            try:
                from src.zero_log_parser.utils import parse_time_range
            except ImportError:
                # Fallback for standalone script usage
                def parse_time_range(time_str, tz_code):
                    # Simple fallback implementation
                    raise ValueError("Time filtering requires package installation")

            start_time, end_time = parse_time_range(args.start_end, tz_code)
        except Exception as e:
            parser.error(f"Invalid --start-end time specification: {e}")
    else:
        # Handle individual --start and --end parameters
        if args.start:
            try:
                try:
                    from src.zero_log_parser.utils import parse_time_filter_start
                except ImportError:
                    raise ValueError("Time filtering requires package installation")
                start_time = parse_time_filter_start(args.start, tz_code)
            except Exception as e:
                parser.error(f"Invalid --start time specification: {e}")

        if args.end:
            try:
                try:
                    from src.zero_log_parser.utils import parse_time_filter_end
                except ImportError:
                    raise ValueError("Time filtering requires package installation")
                end_time = parse_time_filter_end(args.end, tz_code)
            except Exception as e:
                parser.error(f"Invalid --end time specification: {e}")

    if len(bin_files) == 1:
        # Single file - use existing behavior
        bin_file = bin_files[0]
        output_file = args.output or default_parsed_output_for(bin_file)
        parse_log(bin_file, output_file, tz_code=tz_code, verbosity_level=verbosity_level, output_format=output_format,
                  start_time=start_time, end_time=end_time, unnest=args.unnest)
    else:
        # Multiple files - use new multi-file parsing
        parse_multiple_logs(bin_files, args.output,
                            tz_code=tz_code, verbosity_level=verbosity_level, output_format=output_format,
                            start_time=start_time, end_time=end_time, unnest=args.unnest)


if __name__ == '__main__':
    main()
