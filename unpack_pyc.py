"""Read CPython marshal records and interpret ordinary wordcode as data."""

import ast
import re
import sys
import time
import zlib
from itertools import islice
from types import SimpleNamespace

from unpack_pyarmor import LIMIT as PYARMOR_LIMIT, marker as pyarmor_marker, ordinary, report as report_pyarmor
from unpack_python import (ERRORS, HOLDERS, MAX_DEPTH, MAX_TURNS, MISSING, PLAIN, UNARY as UNARY_OPERATORS, Bound, Builtin, Class,
                           Compiled, Cut, Error, File, Function, Instance, Jump, Marshal, Raised, Real, Remote, Scope, Unknown, bytecode_version)

# CPython 3.8 through 3.14, Lib/opcode.py and Lib/_opcode_metadata.py (PSF License).
# An entry gives the opcode number, its name, and its count of inline cache words, if any.
TABLES = {
    8: (
        "1:POP_TOP 2:ROT_TWO 3:ROT_THREE 4:DUP_TOP 5:DUP_TOP_TWO 6:ROT_FOUR 9:NOP 10:UNARY_POSITIVE 11:UNARY_NEGATIVE "
        "12:UNARY_NOT 15:UNARY_INVERT 16:BINARY_MATRIX_MULTIPLY 17:INPLACE_MATRIX_MULTIPLY 19:BINARY_POWER 20:BINARY_MULTIPLY "
        "22:BINARY_MODULO 23:BINARY_ADD 24:BINARY_SUBTRACT 25:BINARY_SUBSCR 26:BINARY_FLOOR_DIVIDE 27:BINARY_TRUE_DIVIDE "
        "28:INPLACE_FLOOR_DIVIDE 29:INPLACE_TRUE_DIVIDE 50:GET_AITER 51:GET_ANEXT 52:BEFORE_ASYNC_WITH 53:BEGIN_FINALLY "
        "54:END_ASYNC_FOR 55:INPLACE_ADD 56:INPLACE_SUBTRACT 57:INPLACE_MULTIPLY 59:INPLACE_MODULO 60:STORE_SUBSCR "
        "61:DELETE_SUBSCR 62:BINARY_LSHIFT 63:BINARY_RSHIFT 64:BINARY_AND 65:BINARY_XOR 66:BINARY_OR 67:INPLACE_POWER 68:GET_ITER "
        "69:GET_YIELD_FROM_ITER 70:PRINT_EXPR 71:LOAD_BUILD_CLASS 72:YIELD_FROM 73:GET_AWAITABLE 75:INPLACE_LSHIFT "
        "76:INPLACE_RSHIFT 77:INPLACE_AND 78:INPLACE_XOR 79:INPLACE_OR 81:WITH_CLEANUP_START 82:WITH_CLEANUP_FINISH "
        "83:RETURN_VALUE 84:IMPORT_STAR 85:SETUP_ANNOTATIONS 86:YIELD_VALUE 87:POP_BLOCK 88:END_FINALLY 89:POP_EXCEPT "
        "90:STORE_NAME 91:DELETE_NAME 92:UNPACK_SEQUENCE 93:FOR_ITER 94:UNPACK_EX 95:STORE_ATTR 96:DELETE_ATTR 97:STORE_GLOBAL "
        "98:DELETE_GLOBAL 100:LOAD_CONST 101:LOAD_NAME 102:BUILD_TUPLE 103:BUILD_LIST 104:BUILD_SET 105:BUILD_MAP 106:LOAD_ATTR "
        "107:COMPARE_OP 108:IMPORT_NAME 109:IMPORT_FROM 110:JUMP_FORWARD 111:JUMP_IF_FALSE_OR_POP 112:JUMP_IF_TRUE_OR_POP "
        "113:JUMP_ABSOLUTE 114:POP_JUMP_IF_FALSE 115:POP_JUMP_IF_TRUE 116:LOAD_GLOBAL 122:SETUP_FINALLY 124:LOAD_FAST "
        "125:STORE_FAST 126:DELETE_FAST 130:RAISE_VARARGS 131:CALL_FUNCTION 132:MAKE_FUNCTION 133:BUILD_SLICE 135:LOAD_CLOSURE "
        "136:LOAD_DEREF 137:STORE_DEREF 138:DELETE_DEREF 141:CALL_FUNCTION_KW 142:CALL_FUNCTION_EX 143:SETUP_WITH "
        "144:EXTENDED_ARG 145:LIST_APPEND 146:SET_ADD 147:MAP_ADD 148:LOAD_CLASSDEREF 149:BUILD_LIST_UNPACK 150:BUILD_MAP_UNPACK "
        "151:BUILD_MAP_UNPACK_WITH_CALL 152:BUILD_TUPLE_UNPACK 153:BUILD_SET_UNPACK 154:SETUP_ASYNC_WITH 155:FORMAT_VALUE "
        "156:BUILD_CONST_KEY_MAP 157:BUILD_STRING 158:BUILD_TUPLE_UNPACK_WITH_CALL 160:LOAD_METHOD 161:CALL_METHOD "
        "162:CALL_FINALLY 163:POP_FINALLY"),
    9: (
        "1:POP_TOP 2:ROT_TWO 3:ROT_THREE 4:DUP_TOP 5:DUP_TOP_TWO 6:ROT_FOUR 9:NOP 10:UNARY_POSITIVE 11:UNARY_NEGATIVE "
        "12:UNARY_NOT 15:UNARY_INVERT 16:BINARY_MATRIX_MULTIPLY 17:INPLACE_MATRIX_MULTIPLY 19:BINARY_POWER 20:BINARY_MULTIPLY "
        "22:BINARY_MODULO 23:BINARY_ADD 24:BINARY_SUBTRACT 25:BINARY_SUBSCR 26:BINARY_FLOOR_DIVIDE 27:BINARY_TRUE_DIVIDE "
        "28:INPLACE_FLOOR_DIVIDE 29:INPLACE_TRUE_DIVIDE 48:RERAISE 49:WITH_EXCEPT_START 50:GET_AITER 51:GET_ANEXT "
        "52:BEFORE_ASYNC_WITH 54:END_ASYNC_FOR 55:INPLACE_ADD 56:INPLACE_SUBTRACT 57:INPLACE_MULTIPLY 59:INPLACE_MODULO "
        "60:STORE_SUBSCR 61:DELETE_SUBSCR 62:BINARY_LSHIFT 63:BINARY_RSHIFT 64:BINARY_AND 65:BINARY_XOR 66:BINARY_OR "
        "67:INPLACE_POWER 68:GET_ITER 69:GET_YIELD_FROM_ITER 70:PRINT_EXPR 71:LOAD_BUILD_CLASS 72:YIELD_FROM 73:GET_AWAITABLE "
        "74:LOAD_ASSERTION_ERROR 75:INPLACE_LSHIFT 76:INPLACE_RSHIFT 77:INPLACE_AND 78:INPLACE_XOR 79:INPLACE_OR 82:LIST_TO_TUPLE "
        "83:RETURN_VALUE 84:IMPORT_STAR 85:SETUP_ANNOTATIONS 86:YIELD_VALUE 87:POP_BLOCK 89:POP_EXCEPT 90:STORE_NAME "
        "91:DELETE_NAME 92:UNPACK_SEQUENCE 93:FOR_ITER 94:UNPACK_EX 95:STORE_ATTR 96:DELETE_ATTR 97:STORE_GLOBAL 98:DELETE_GLOBAL "
        "100:LOAD_CONST 101:LOAD_NAME 102:BUILD_TUPLE 103:BUILD_LIST 104:BUILD_SET 105:BUILD_MAP 106:LOAD_ATTR 107:COMPARE_OP "
        "108:IMPORT_NAME 109:IMPORT_FROM 110:JUMP_FORWARD 111:JUMP_IF_FALSE_OR_POP 112:JUMP_IF_TRUE_OR_POP 113:JUMP_ABSOLUTE "
        "114:POP_JUMP_IF_FALSE 115:POP_JUMP_IF_TRUE 116:LOAD_GLOBAL 117:IS_OP 118:CONTAINS_OP 121:JUMP_IF_NOT_EXC_MATCH "
        "122:SETUP_FINALLY 124:LOAD_FAST 125:STORE_FAST 126:DELETE_FAST 130:RAISE_VARARGS 131:CALL_FUNCTION 132:MAKE_FUNCTION "
        "133:BUILD_SLICE 135:LOAD_CLOSURE 136:LOAD_DEREF 137:STORE_DEREF 138:DELETE_DEREF 141:CALL_FUNCTION_KW "
        "142:CALL_FUNCTION_EX 143:SETUP_WITH 144:EXTENDED_ARG 145:LIST_APPEND 146:SET_ADD 147:MAP_ADD 148:LOAD_CLASSDEREF "
        "154:SETUP_ASYNC_WITH 155:FORMAT_VALUE 156:BUILD_CONST_KEY_MAP 157:BUILD_STRING 160:LOAD_METHOD 161:CALL_METHOD "
        "162:LIST_EXTEND 163:SET_UPDATE 164:DICT_MERGE 165:DICT_UPDATE"),
    10: (
        "1:POP_TOP 2:ROT_TWO 3:ROT_THREE 4:DUP_TOP 5:DUP_TOP_TWO 6:ROT_FOUR 9:NOP 10:UNARY_POSITIVE 11:UNARY_NEGATIVE "
        "12:UNARY_NOT 15:UNARY_INVERT 16:BINARY_MATRIX_MULTIPLY 17:INPLACE_MATRIX_MULTIPLY 19:BINARY_POWER 20:BINARY_MULTIPLY "
        "22:BINARY_MODULO 23:BINARY_ADD 24:BINARY_SUBTRACT 25:BINARY_SUBSCR 26:BINARY_FLOOR_DIVIDE 27:BINARY_TRUE_DIVIDE "
        "28:INPLACE_FLOOR_DIVIDE 29:INPLACE_TRUE_DIVIDE 30:GET_LEN 31:MATCH_MAPPING 32:MATCH_SEQUENCE 33:MATCH_KEYS "
        "34:COPY_DICT_WITHOUT_KEYS 49:WITH_EXCEPT_START 50:GET_AITER 51:GET_ANEXT 52:BEFORE_ASYNC_WITH 54:END_ASYNC_FOR "
        "55:INPLACE_ADD 56:INPLACE_SUBTRACT 57:INPLACE_MULTIPLY 59:INPLACE_MODULO 60:STORE_SUBSCR 61:DELETE_SUBSCR "
        "62:BINARY_LSHIFT 63:BINARY_RSHIFT 64:BINARY_AND 65:BINARY_XOR 66:BINARY_OR 67:INPLACE_POWER 68:GET_ITER "
        "69:GET_YIELD_FROM_ITER 70:PRINT_EXPR 71:LOAD_BUILD_CLASS 72:YIELD_FROM 73:GET_AWAITABLE 74:LOAD_ASSERTION_ERROR "
        "75:INPLACE_LSHIFT 76:INPLACE_RSHIFT 77:INPLACE_AND 78:INPLACE_XOR 79:INPLACE_OR 82:LIST_TO_TUPLE 83:RETURN_VALUE "
        "84:IMPORT_STAR 85:SETUP_ANNOTATIONS 86:YIELD_VALUE 87:POP_BLOCK 89:POP_EXCEPT 90:STORE_NAME 91:DELETE_NAME "
        "92:UNPACK_SEQUENCE 93:FOR_ITER 94:UNPACK_EX 95:STORE_ATTR 96:DELETE_ATTR 97:STORE_GLOBAL 98:DELETE_GLOBAL 99:ROT_N "
        "100:LOAD_CONST 101:LOAD_NAME 102:BUILD_TUPLE 103:BUILD_LIST 104:BUILD_SET 105:BUILD_MAP 106:LOAD_ATTR 107:COMPARE_OP "
        "108:IMPORT_NAME 109:IMPORT_FROM 110:JUMP_FORWARD 111:JUMP_IF_FALSE_OR_POP 112:JUMP_IF_TRUE_OR_POP 113:JUMP_ABSOLUTE "
        "114:POP_JUMP_IF_FALSE 115:POP_JUMP_IF_TRUE 116:LOAD_GLOBAL 117:IS_OP 118:CONTAINS_OP 119:RERAISE "
        "121:JUMP_IF_NOT_EXC_MATCH 122:SETUP_FINALLY 124:LOAD_FAST 125:STORE_FAST 126:DELETE_FAST 129:GEN_START 130:RAISE_VARARGS "
        "131:CALL_FUNCTION 132:MAKE_FUNCTION 133:BUILD_SLICE 135:LOAD_CLOSURE 136:LOAD_DEREF 137:STORE_DEREF 138:DELETE_DEREF "
        "141:CALL_FUNCTION_KW 142:CALL_FUNCTION_EX 143:SETUP_WITH 144:EXTENDED_ARG 145:LIST_APPEND 146:SET_ADD 147:MAP_ADD "
        "148:LOAD_CLASSDEREF 152:MATCH_CLASS 154:SETUP_ASYNC_WITH 155:FORMAT_VALUE 156:BUILD_CONST_KEY_MAP 157:BUILD_STRING "
        "160:LOAD_METHOD 161:CALL_METHOD 162:LIST_EXTEND 163:SET_UPDATE 164:DICT_MERGE 165:DICT_UPDATE"),
    11: (
        "0:CACHE 1:POP_TOP 2:PUSH_NULL 9:NOP 10:UNARY_POSITIVE 11:UNARY_NEGATIVE 12:UNARY_NOT 15:UNARY_INVERT 25:BINARY_SUBSCR/4 "
        "30:GET_LEN 31:MATCH_MAPPING 32:MATCH_SEQUENCE 33:MATCH_KEYS 35:PUSH_EXC_INFO 36:CHECK_EXC_MATCH 37:CHECK_EG_MATCH "
        "49:WITH_EXCEPT_START 50:GET_AITER 51:GET_ANEXT 52:BEFORE_ASYNC_WITH 53:BEFORE_WITH 54:END_ASYNC_FOR 60:STORE_SUBSCR/1 "
        "61:DELETE_SUBSCR 68:GET_ITER 69:GET_YIELD_FROM_ITER 70:PRINT_EXPR 71:LOAD_BUILD_CLASS 74:LOAD_ASSERTION_ERROR "
        "75:RETURN_GENERATOR 82:LIST_TO_TUPLE 83:RETURN_VALUE 84:IMPORT_STAR 85:SETUP_ANNOTATIONS 86:YIELD_VALUE "
        "87:ASYNC_GEN_WRAP 88:PREP_RERAISE_STAR 89:POP_EXCEPT 90:STORE_NAME 91:DELETE_NAME 92:UNPACK_SEQUENCE/1 93:FOR_ITER "
        "94:UNPACK_EX 95:STORE_ATTR/4 96:DELETE_ATTR 97:STORE_GLOBAL 98:DELETE_GLOBAL 99:SWAP 100:LOAD_CONST 101:LOAD_NAME "
        "102:BUILD_TUPLE 103:BUILD_LIST 104:BUILD_SET 105:BUILD_MAP 106:LOAD_ATTR/4 107:COMPARE_OP/2 108:IMPORT_NAME "
        "109:IMPORT_FROM 110:JUMP_FORWARD 111:JUMP_IF_FALSE_OR_POP 112:JUMP_IF_TRUE_OR_POP 114:POP_JUMP_FORWARD_IF_FALSE "
        "115:POP_JUMP_FORWARD_IF_TRUE 116:LOAD_GLOBAL/5 117:IS_OP 118:CONTAINS_OP 119:RERAISE 120:COPY 122:BINARY_OP/1 123:SEND "
        "124:LOAD_FAST 125:STORE_FAST 126:DELETE_FAST 128:POP_JUMP_FORWARD_IF_NOT_NONE 129:POP_JUMP_FORWARD_IF_NONE "
        "130:RAISE_VARARGS 131:GET_AWAITABLE 132:MAKE_FUNCTION 133:BUILD_SLICE 134:JUMP_BACKWARD_NO_INTERRUPT 135:MAKE_CELL "
        "136:LOAD_CLOSURE 137:LOAD_DEREF 138:STORE_DEREF 139:DELETE_DEREF 140:JUMP_BACKWARD 142:CALL_FUNCTION_EX 144:EXTENDED_ARG "
        "145:LIST_APPEND 146:SET_ADD 147:MAP_ADD 148:LOAD_CLASSDEREF 149:COPY_FREE_VARS 151:RESUME 152:MATCH_CLASS "
        "155:FORMAT_VALUE 156:BUILD_CONST_KEY_MAP 157:BUILD_STRING 160:LOAD_METHOD/10 162:LIST_EXTEND 163:SET_UPDATE "
        "164:DICT_MERGE 165:DICT_UPDATE 166:PRECALL/1 171:CALL/4 172:KW_NAMES 173:POP_JUMP_BACKWARD_IF_NOT_NONE "
        "174:POP_JUMP_BACKWARD_IF_NONE 175:POP_JUMP_BACKWARD_IF_FALSE 176:POP_JUMP_BACKWARD_IF_TRUE"),
    12: (
        "0:CACHE 1:POP_TOP 2:PUSH_NULL 3:INTERPRETER_EXIT 4:END_FOR 5:END_SEND 9:NOP 11:UNARY_NEGATIVE 12:UNARY_NOT "
        "15:UNARY_INVERT 25:BINARY_SUBSCR/1 26:BINARY_SLICE 27:STORE_SLICE 30:GET_LEN 31:MATCH_MAPPING 32:MATCH_SEQUENCE "
        "33:MATCH_KEYS 35:PUSH_EXC_INFO 36:CHECK_EXC_MATCH 37:CHECK_EG_MATCH 49:WITH_EXCEPT_START 50:GET_AITER 51:GET_ANEXT "
        "52:BEFORE_ASYNC_WITH 53:BEFORE_WITH 54:END_ASYNC_FOR 55:CLEANUP_THROW 60:STORE_SUBSCR/1 61:DELETE_SUBSCR 68:GET_ITER "
        "69:GET_YIELD_FROM_ITER 71:LOAD_BUILD_CLASS 74:LOAD_ASSERTION_ERROR 75:RETURN_GENERATOR 83:RETURN_VALUE "
        "85:SETUP_ANNOTATIONS 87:LOAD_LOCALS 89:POP_EXCEPT 90:STORE_NAME 91:DELETE_NAME 92:UNPACK_SEQUENCE/1 93:FOR_ITER/1 "
        "94:UNPACK_EX 95:STORE_ATTR/4 96:DELETE_ATTR 97:STORE_GLOBAL 98:DELETE_GLOBAL 99:SWAP 100:LOAD_CONST 101:LOAD_NAME "
        "102:BUILD_TUPLE 103:BUILD_LIST 104:BUILD_SET 105:BUILD_MAP 106:LOAD_ATTR/9 107:COMPARE_OP/1 108:IMPORT_NAME "
        "109:IMPORT_FROM 110:JUMP_FORWARD 114:POP_JUMP_IF_FALSE 115:POP_JUMP_IF_TRUE 116:LOAD_GLOBAL/4 117:IS_OP 118:CONTAINS_OP "
        "119:RERAISE 120:COPY 121:RETURN_CONST 122:BINARY_OP/1 123:SEND/1 124:LOAD_FAST 125:STORE_FAST 126:DELETE_FAST "
        "127:LOAD_FAST_CHECK 128:POP_JUMP_IF_NOT_NONE 129:POP_JUMP_IF_NONE 130:RAISE_VARARGS 131:GET_AWAITABLE 132:MAKE_FUNCTION "
        "133:BUILD_SLICE 134:JUMP_BACKWARD_NO_INTERRUPT 135:MAKE_CELL 136:LOAD_CLOSURE 137:LOAD_DEREF 138:STORE_DEREF "
        "139:DELETE_DEREF 140:JUMP_BACKWARD 141:LOAD_SUPER_ATTR/1 142:CALL_FUNCTION_EX 143:LOAD_FAST_AND_CLEAR 144:EXTENDED_ARG "
        "145:LIST_APPEND 146:SET_ADD 147:MAP_ADD 149:COPY_FREE_VARS 150:YIELD_VALUE 151:RESUME 152:MATCH_CLASS 155:FORMAT_VALUE "
        "156:BUILD_CONST_KEY_MAP 157:BUILD_STRING 162:LIST_EXTEND 163:SET_UPDATE 164:DICT_MERGE 165:DICT_UPDATE 171:CALL/3 "
        "172:KW_NAMES 173:CALL_INTRINSIC_1 174:CALL_INTRINSIC_2 175:LOAD_FROM_DICT_OR_GLOBALS 176:LOAD_FROM_DICT_OR_DEREF"),
    13: (
        "0:CACHE 1:BEFORE_ASYNC_WITH 2:BEFORE_WITH 4:BINARY_SLICE 5:BINARY_SUBSCR/1 6:CHECK_EG_MATCH 7:CHECK_EXC_MATCH "
        "8:CLEANUP_THROW 9:DELETE_SUBSCR 10:END_ASYNC_FOR 11:END_FOR 12:END_SEND 13:EXIT_INIT_CHECK 14:FORMAT_SIMPLE "
        "15:FORMAT_WITH_SPEC 16:GET_AITER 18:GET_ANEXT 19:GET_ITER 20:GET_LEN 21:GET_YIELD_FROM_ITER 22:INTERPRETER_EXIT "
        "23:LOAD_ASSERTION_ERROR 24:LOAD_BUILD_CLASS 25:LOAD_LOCALS 26:MAKE_FUNCTION 27:MATCH_KEYS 28:MATCH_MAPPING "
        "29:MATCH_SEQUENCE 30:NOP 31:POP_EXCEPT 32:POP_TOP 33:PUSH_EXC_INFO 34:PUSH_NULL 35:RETURN_GENERATOR 36:RETURN_VALUE "
        "37:SETUP_ANNOTATIONS 38:STORE_SLICE 39:STORE_SUBSCR/1 40:TO_BOOL/3 41:UNARY_INVERT 42:UNARY_NEGATIVE 43:UNARY_NOT "
        "44:WITH_EXCEPT_START 45:BINARY_OP/1 46:BUILD_CONST_KEY_MAP 47:BUILD_LIST 48:BUILD_MAP 49:BUILD_SET 50:BUILD_SLICE "
        "51:BUILD_STRING 52:BUILD_TUPLE 53:CALL/3 54:CALL_FUNCTION_EX 55:CALL_INTRINSIC_1 56:CALL_INTRINSIC_2 57:CALL_KW "
        "58:COMPARE_OP/1 59:CONTAINS_OP/1 60:CONVERT_VALUE 61:COPY 62:COPY_FREE_VARS 63:DELETE_ATTR 64:DELETE_DEREF "
        "65:DELETE_FAST 66:DELETE_GLOBAL 67:DELETE_NAME 68:DICT_MERGE 69:DICT_UPDATE 70:ENTER_EXECUTOR 71:EXTENDED_ARG "
        "72:FOR_ITER/1 73:GET_AWAITABLE 74:IMPORT_FROM 75:IMPORT_NAME 76:IS_OP 77:JUMP_BACKWARD/1 78:JUMP_BACKWARD_NO_INTERRUPT "
        "79:JUMP_FORWARD 80:LIST_APPEND 81:LIST_EXTEND 82:LOAD_ATTR/9 83:LOAD_CONST 84:LOAD_DEREF 85:LOAD_FAST "
        "86:LOAD_FAST_AND_CLEAR 87:LOAD_FAST_CHECK 88:LOAD_FAST_LOAD_FAST 89:LOAD_FROM_DICT_OR_DEREF 90:LOAD_FROM_DICT_OR_GLOBALS "
        "91:LOAD_GLOBAL/4 92:LOAD_NAME 93:LOAD_SUPER_ATTR/1 94:MAKE_CELL 95:MAP_ADD 96:MATCH_CLASS 97:POP_JUMP_IF_FALSE/1 "
        "98:POP_JUMP_IF_NONE/1 99:POP_JUMP_IF_NOT_NONE/1 100:POP_JUMP_IF_TRUE/1 101:RAISE_VARARGS 102:RERAISE 103:RETURN_CONST "
        "104:SEND/1 105:SET_ADD 106:SET_FUNCTION_ATTRIBUTE 107:SET_UPDATE 108:STORE_ATTR/4 109:STORE_DEREF 110:STORE_FAST "
        "111:STORE_FAST_LOAD_FAST 112:STORE_FAST_STORE_FAST 113:STORE_GLOBAL 114:STORE_NAME 115:SWAP 116:UNPACK_EX "
        "117:UNPACK_SEQUENCE/1 118:YIELD_VALUE 149:RESUME"),
    14: (
        "0:CACHE 1:BINARY_SLICE 2:BUILD_TEMPLATE 4:CALL_FUNCTION_EX 5:CHECK_EG_MATCH 6:CHECK_EXC_MATCH 7:CLEANUP_THROW "
        "8:DELETE_SUBSCR 9:END_FOR 10:END_SEND 11:EXIT_INIT_CHECK 12:FORMAT_SIMPLE 13:FORMAT_WITH_SPEC 14:GET_AITER 15:GET_ANEXT "
        "16:GET_ITER 18:GET_LEN 19:GET_YIELD_FROM_ITER 20:INTERPRETER_EXIT 21:LOAD_BUILD_CLASS 22:LOAD_LOCALS 23:MAKE_FUNCTION "
        "24:MATCH_KEYS 25:MATCH_MAPPING 26:MATCH_SEQUENCE 27:NOP 28:NOT_TAKEN 29:POP_EXCEPT 30:POP_ITER 31:POP_TOP "
        "32:PUSH_EXC_INFO 33:PUSH_NULL 34:RETURN_GENERATOR 35:RETURN_VALUE 36:SETUP_ANNOTATIONS 37:STORE_SLICE 38:STORE_SUBSCR/1 "
        "39:TO_BOOL/3 40:UNARY_INVERT 41:UNARY_NEGATIVE 42:UNARY_NOT 43:WITH_EXCEPT_START 44:BINARY_OP/5 45:BUILD_INTERPOLATION "
        "46:BUILD_LIST 47:BUILD_MAP 48:BUILD_SET 49:BUILD_SLICE 50:BUILD_STRING 51:BUILD_TUPLE 52:CALL/3 53:CALL_INTRINSIC_1 "
        "54:CALL_INTRINSIC_2 55:CALL_KW/3 56:COMPARE_OP/1 57:CONTAINS_OP/1 58:CONVERT_VALUE 59:COPY 60:COPY_FREE_VARS "
        "61:DELETE_ATTR 62:DELETE_DEREF 63:DELETE_FAST 64:DELETE_GLOBAL 65:DELETE_NAME 66:DICT_MERGE 67:DICT_UPDATE "
        "68:END_ASYNC_FOR 69:EXTENDED_ARG 70:FOR_ITER/1 71:GET_AWAITABLE 72:IMPORT_FROM 73:IMPORT_NAME 74:IS_OP "
        "75:JUMP_BACKWARD/1 76:JUMP_BACKWARD_NO_INTERRUPT 77:JUMP_FORWARD 78:LIST_APPEND 79:LIST_EXTEND 80:LOAD_ATTR/9 "
        "81:LOAD_COMMON_CONSTANT 82:LOAD_CONST 83:LOAD_DEREF 84:LOAD_FAST 85:LOAD_FAST_AND_CLEAR 86:LOAD_FAST_BORROW "
        "87:LOAD_FAST_BORROW_LOAD_FAST_BORROW 88:LOAD_FAST_CHECK 89:LOAD_FAST_LOAD_FAST 90:LOAD_FROM_DICT_OR_DEREF "
        "91:LOAD_FROM_DICT_OR_GLOBALS 92:LOAD_GLOBAL/4 93:LOAD_NAME 94:LOAD_SMALL_INT 95:LOAD_SPECIAL 96:LOAD_SUPER_ATTR/1 "
        "97:MAKE_CELL 98:MAP_ADD 99:MATCH_CLASS 100:POP_JUMP_IF_FALSE/1 101:POP_JUMP_IF_NONE/1 102:POP_JUMP_IF_NOT_NONE/1 "
        "103:POP_JUMP_IF_TRUE/1 104:RAISE_VARARGS 105:RERAISE 106:SEND/1 107:SET_ADD 108:SET_FUNCTION_ATTRIBUTE 109:SET_UPDATE "
        "110:STORE_ATTR/4 111:STORE_DEREF 112:STORE_FAST 113:STORE_FAST_LOAD_FAST 114:STORE_FAST_STORE_FAST 115:STORE_GLOBAL "
        "116:STORE_NAME 117:SWAP 118:UNPACK_EX 119:UNPACK_SEQUENCE/1 120:YIELD_VALUE 128:RESUME 255:ENTER_EXECUTOR"),
}
OPS = {minor: {int(number): (name, int(count or 0)) for number, entry in (word.split(":") for word in table.split())
               for name, _, count in (entry.partition("/"),)} for minor, table in TABLES.items()}
MAGICS = dict(zip(range(8, 15), (3413, 3425, 3439, 3495, 3531, 3571, 3627)))
OP_NAMES = {
    "ADD": ast.Add, "AND": ast.BitAnd, "FLOOR_DIVIDE": ast.FloorDiv, "LSHIFT": ast.LShift,
    "MATRIX_MULTIPLY": ast.MatMult, "MULTIPLY": ast.Mult, "REMAINDER": ast.Mod, "MODULO": ast.Mod,
    "OR": ast.BitOr, "POWER": ast.Pow, "RSHIFT": ast.RShift, "SUBTRACT": ast.Sub, "TRUE_DIVIDE": ast.Div, "XOR": ast.BitXor,
}
BINARY = tuple(OP_NAMES[name] for name in ("ADD", "AND", "FLOOR_DIVIDE", "LSHIFT", "MATRIX_MULTIPLY", "MULTIPLY",
                                          "REMAINDER", "OR", "POWER", "RSHIFT", "SUBTRACT", "TRUE_DIVIDE", "XOR"))
COMPARE = (ast.Lt, ast.LtE, ast.Eq, ast.NotEq, ast.Gt, ast.GtE, ast.In, ast.NotIn, ast.Is, ast.IsNot)
UNARY = {"UNARY_POSITIVE": ast.UAdd, "UNARY_NEGATIVE": ast.USub, "UNARY_INVERT": ast.Invert}
ABSOLUTE = {"JUMP_ABSOLUTE", "JUMP_IF_NOT_EXC_MATCH"}
RELATIVE = {"FOR_ITER", "SEND", "SETUP_FINALLY", "SETUP_WITH", "SETUP_ASYNC_WITH", "CALL_FINALLY", "END_ASYNC_FOR"}
NAME_OPS = {"LOAD_NAME", "STORE_NAME", "DELETE_NAME", "LOAD_GLOBAL", "STORE_GLOBAL", "DELETE_GLOBAL", "LOAD_ATTR",
            "STORE_ATTR", "DELETE_ATTR", "IMPORT_NAME", "IMPORT_FROM", "LOAD_METHOD", "LOAD_SUPER_ATTR", "LOAD_FROM_DICT_OR_GLOBALS"}
CONST_OPS = {"LOAD_CONST", "RETURN_CONST", "KW_NAMES"}
CLOSURE_OPS = {"LOAD_CLOSURE", "LOAD_DEREF", "STORE_DEREF", "DELETE_DEREF", "LOAD_CLASSDEREF", "MAKE_CELL", "LOAD_FROM_DICT_OR_DEREF"}
LOCAL_OPS = {"LOAD_FAST", "STORE_FAST", "DELETE_FAST", "LOAD_FAST_CHECK", "LOAD_FAST_AND_CLEAR", "LOAD_FAST_BORROW"}
PAIRED_OPS = {"LOAD_FAST_LOAD_FAST", "LOAD_FAST_BORROW_LOAD_FAST_BORROW", "STORE_FAST_STORE_FAST", "STORE_FAST_LOAD_FAST"}
NOOP = {"NOP", "RESUME", "NOT_TAKEN", "PRECALL", "COPY_FREE_VARS", "MAKE_CELL", "GET_AWAITABLE", "END_FOR", "GEN_START",
        "ASYNC_GEN_WRAP", "GET_YIELD_FROM_ITER"}
NULL = object()
STOP = object()
MAX_WORDS = 250_000
MAX_FORKS = 96  # Per frame. A dispatcher must leave room for the handlers it calls.
MAX_WRAPPERS = 8  # Protected code inside protected code.
JUMPS = {"JUMP_FORWARD", "JUMP_BACKWARD", "JUMP_BACKWARD_NO_INTERRUPT", "JUMP_ABSOLUTE"}
PYZ_LIBRARIES = frozenset("""
    certifi cffi charset_normalizer click cryptography Crypto Cryptodome idna numpy packaging pandas PIL pkg_resources
    PyInstaller requests setuptools six urllib3
""".split()) | getattr(sys, "stdlib_module_names", frozenset("""
    abc aifc argparse array ast asyncio atexit audioop base64 bdb binascii bisect builtins bz2 cProfile calendar cgi cgitb chunk
    cmath cmd code codecs codeop collections colorsys compileall concurrent configparser contextlib contextvars copy
    copyreg crypt csv ctypes curses dataclasses datetime dbm decimal difflib dis distutils doctest email encodings ensurepip enum
    errno faulthandler fcntl filecmp fileinput fnmatch fractions ftplib functools gc genericpath getopt getpass gettext glob
    graphlib grp gzip hashlib heapq hmac html http idlelib imaplib imghdr importlib inspect io ipaddress itertools json
    keyword lib2to3 linecache locale logging lzma mailbox mailcap marshal math mimetypes mmap modulefinder msilib msvcrt
    multiprocessing netrc nis nntplib nt ntpath nturl2path numbers opcode operator optparse os ossaudiodev pathlib pdb pickle
    pickletools pipes pkgutil platform plistlib poplib posix posixpath pprint profile pstats pty pwd py_compile pyclbr pydoc
    pydoc_data pyexpat queue quopri random re readline reprlib resource rlcompleter runpy sched secrets select selectors
    shelve shlex shutil signal site smtplib sndhdr socket socketserver spwd sqlite3 sre_compile sre_constants sre_parse ssl
    stat statistics string stringprep struct subprocess sunau symbol symtable sys sysconfig syslog tabnanny tarfile telnetlib
    tempfile termios textwrap this threading time timeit tkinter token tokenize tomllib trace traceback tracemalloc tty turtle
    turtledemo types typing unicodedata unittest urllib uu uuid venv warnings wave weakref webbrowser winreg winsound
    wsgiref xdrlib xml xmlrpc zipapp zipfile zipimport zlib zoneinfo
""".split()))


class Unsupported(ValueError):
    """A layout or instruction that cannot be followed."""



def table_entries(data):
    """Read the 6 bit varints in a 3.11+ exception table."""
    if len(data) > MAX_WORDS * 4:
        raise Unsupported("exception table size")
    numbers, value, continued = [], 0, False
    for byte in data:
        value = value << 6 | (byte & 63)
        continued = bool(byte & 64)
        if value > MAX_WORDS * 4:
            raise Unsupported("exception table")
        if not continued:
            numbers.append(value)
            value = 0
    if continued or len(numbers) % 4:
        raise Unsupported("exception table")
    return [(start, start + size, target, depth >> 1, depth & 1)
            for start, size, target, depth in zip(numbers[::4], numbers[1::4], numbers[2::4], numbers[3::4])]


def instructions(code, minor, reader):
    """Offsets count 2 byte words, including the EXTENDED_ARG prefixes and cache words."""
    raw = code["code"]
    if not raw or len(raw) % 2 or len(raw) // 2 > MAX_WORDS or code["stack"] > MAX_WORDS:
        raise Unsupported("code size")
    if code["args"] + code["kwonly"] + bool(code["flags"] & 4) + bool(code["flags"] & 8) > len(code["locals"]):
        raise Unsupported("argument table")
    ops, found, pos, prefix, arg = OPS[minor], {}, 0, 0, 0
    start = 0
    while pos * 2 < len(raw):
        reader.step()
        opcode, low = raw[2 * pos:2 * pos + 2]
        op, caches = ops.get(opcode, ("", 0))
        if not op or op in ("CACHE", "ENTER_EXECUTOR", "INTERPRETER_EXIT"):
            raise Unsupported(f"opcode {opcode}")
        arg = arg << 8 | low
        pos += 1
        if op == "EXTENDED_ARG":
            prefix += 1
            if prefix > 3:
                raise Unsupported("extended argument")
            continue
        if pos + caches > len(raw) // 2 or any(raw[2 * pos:2 * (pos + caches):2]):
            raise Unsupported("inline cache")
        pos += caches
        target, detail = None, None
        if op in ABSOLUTE or minor < 11 and (op.startswith("POP_JUMP") or op.endswith("_OR_POP")):
            target = arg // 2 if minor < 10 else arg
            if minor < 10 and arg % 2:
                raise Unsupported("unaligned jump")
        elif op in RELATIVE or "JUMP" in op:
            target = pos + (-arg if "BACKWARD" in op else arg) // (2 if minor < 10 else 1)
            if minor < 10 and arg % 2:
                raise Unsupported("unaligned jump")
        if op in CONST_OPS:
            detail = code["consts"][arg]
        elif op == "LOAD_SMALL_INT":
            detail = arg
        elif op in NAME_OPS:
            shift = 1 if op == "LOAD_GLOBAL" and minor >= 11 or op == "LOAD_ATTR" and minor >= 12 else 2 if op == "LOAD_SUPER_ATTR" else 0
            detail = code["names"][arg >> shift]
        elif op in CLOSURE_OPS:
            detail = code["locals" if minor >= 11 else "cells"][arg]
        elif op in LOCAL_OPS:
            detail = code["locals"][arg]
        elif op in PAIRED_OPS:
            detail = code["locals"][arg >> 4], code["locals"][arg & 15]
        found[start] = op, arg, detail, pos, target
        start, prefix, arg = pos, 0, 0
    if prefix or any(target is not None and target not in found for _, _, _, _, target in found.values()):
        raise Unsupported("jump outside the code")
    handlers = table_entries(code["exceptions"])
    if any(a not in found or b not in found and b != pos or c not in found or a >= b or d > code["stack"]
           for a, b, c, d, _ in handlers):
        raise Unsupported("exception table range")
    return found, handlers


class Cell:
    def __init__(self, value=MISSING):
        self.value = value


class ByteFunction(Function):
    def __init__(self, vm, code, scope):
        local = code["locals"]
        args, kwonly, flags = code["args"], code["kwonly"], code["flags"]
        tail = args + kwonly
        parameters = ast.arguments(posonlyargs=[], args=[ast.arg(arg=n) for n in local[:args]],
                                   kwonlyargs=[ast.arg(arg=n) for n in local[args:tail]],
                                   vararg=ast.arg(arg=local[tail]) if flags & 4 else None,
                                   kwarg=ast.arg(arg=local[tail + bool(flags & 4)]) if flags & 8 else None)
        super().__init__(ast.FunctionDef(name=code["name"], args=parameters), scope, (), {}, scope.owner)
        self.vm, self.code, self.closure = vm, code, ()

    def run(self, scope):
        return self.vm.frame(self.code, scope, self.closure)


def display(value, depth=0):
    if isinstance(value, Compiled):
        return f"<code {value['qualname'][:100]}>"
    if isinstance(value, (Unknown, Builtin, Function, Class, Real, Error)):
        return value.name[:120]
    if isinstance(value, Bound):
        return display(value.function)
    if isinstance(value, File):
        return repr(value.path[:120])
    if isinstance(value, (str, bytes, bytearray)):
        return repr(value[:180]) + ("..." if len(value) > 180 else "")
    if isinstance(value, int) and value.bit_length() > 500:
        return f"<integer, {value.bit_length()} bits>"
    if isinstance(value, (list, tuple, dict)):
        a, b = ("[", "]") if isinstance(value, list) else ("(", ")") if isinstance(value, tuple) else ("{", "}")
        if depth > 2:
            return a + "..." + b
        shown = [f"{display(k, depth + 1)}: {display(value[k], depth + 1)}" if isinstance(value, dict)
                 else display(k, depth + 1) for k in islice(value, 8)]
        text = ", ".join(shown)
        return a + text[:250] + (", ..." if len(value) > 8 or len(text) > 250 else "") + b
    return repr(value) if isinstance(value, PLAIN) else f"<{type(value).__name__}>"


def get_version(parsed, version, hint, reader):
    root, codes = parsed
    if version:
        candidates = (int(version[2:]),) if version in {f"3.{n}" for n in OPS} else ()
    elif root["modern"]:
        # RESUME and the mandatory leading instructions normally disambiguate the modern tables.
        candidates = (hint, 11, 12, 13, 14)
    elif root["layout"] == 6:
        candidates = (hint, 9, 10, 8)
    else:
        candidates = ()
    for minor in dict.fromkeys(candidates):
        if minor not in OPS or root["modern"] != (minor >= 11):
            continue
        try:
            decoded = {id(code): instructions(code, minor, reader) for code in codes}
            if minor >= 11 and any(not any(op == "RESUME" and arg == 0 for op, arg, _, _, _ in body.values())
                                   for body, _ in decoded.values()):
                continue
        except (Unsupported, TypeError, IndexError):
            continue
        return minor, decoded
    return None, {}


def read_code(data, name, reader, scope, hint=None, report=False):
    version = bytecode_version(data)
    events = reader.events
    minor = int(version[2:]) if version in {f"3.{n}" for n in OPS} else None
    if not version and data[2:4] == b"\r\n":
        version = "version unknown"
    for start in (16, 12, 8) if version else (0,):
        parser = Marshal(data[start:], minor, reader.deadline)
        try:
            root = parser.read()
            if not isinstance(root, Compiled):
                if report:
                    continue
                return root
        except (ValueError, TypeError, IndexError, RecursionError):
            continue
        break
    else:
        events.note("Peelback could not read this compiled Python code.")
        if report:
            events.failed()
        return Unknown("compiled code")
    names = dict.fromkeys(n for code in parser.codes for n in code["names"])
    texts, seen = {}, set()
    pending = [code["consts"] for code in parser.codes]
    while pending:
        reader.step()
        item = pending.pop()
        if type(item) in HOLDERS:
            if id(item) not in seen:
                seen.add(id(item))
                pending.extend(item)
                if isinstance(item, dict):
                    pending.extend(item.values())
        elif isinstance(item, slice):
            pending.extend((item.start, item.stop, item.step))
        elif isinstance(item, (str, bytes)) and item:
            texts[item] = None
    for item in names:
        if item.isidentifier() or "." in item and all(part.isidentifier() for part in item.split(".")):
            events.used(item)
    if "os" in names:
        for item in ("system", "popen", "startfile", "remove", "unlink", "rename", "replace", "rmdir", "getlogin", "kill"):
            if item in names:
                events.used(f"os.{item}")
    opened = {}
    if armor := pyarmor_marker(names, texts, True):
        opened = report_pyarmor(armor, [*texts][::-1], events, reader.deadline)
        if opened and reader.level >= MAX_WRAPPERS:
            events.note(PYARMOR_LIMIT)
            opened = {}
        reader.level += 1
        try:
            inner = [read_code(data, name, reader, scope, hint, report) for data in opened.values()]
        finally:
            reader.level -= 1
        armor = ordinary(names)  # Other code around the call is read below.
        for payload in opened:
            texts.pop(payload)
    release = minor in MAGICS and int.from_bytes(data[:2], "little") == MAGICS[minor]
    chosen, decoded = (None, {}) if version and not release or armor and not opened else get_version((root, parser.codes), version, hint, reader)
    if opened:
        steps = [(op, detail) for body, _ in decoded.values() for op, _, detail, _, _ in body.values()]
        calls = sum(op.startswith("CALL") and "IN" not in op if armor else op.startswith("LOAD_") and detail == "__pyarmor__" for op, detail in steps)
        if calls > len(opened):
            events.note(PYARMOR_LIMIT)  # More calls than payloads: one of them is put together while the program runs.
        if armor:
            return inner[-1]
    if version and version != "version unknown":
        events.note(f"Compiled with Python {version}.")
    vm = Machine(reader, chosen, decoded)
    result, prior, doubt = Unknown("compiled code"), getattr(reader, "python_minor", None), reader.doubt
    if chosen:
        reader.python_minor = chosen
        if not version and chosen < 11 and not hint:
            events.note("This code has no Python version header. Peelback inferred the wordcode version.")
        try:
            try:
                result = vm.frame(root, scope)
            except Jump:
                if not report:
                    raise
            except Raised as error:
                if not report:
                    raise
                events.note(f"The compiled program would stop with an error ({reader.reason(error.value)[:200]}).")
            if report:
                reader.unused_functions()
        finally:
            reader.python_minor, reader.doubt = prior, doubt
            if report:
                readable(name, events, parser.codes, names, texts, vm)
    elif report:
        readable(name, events, parser.codes, names, texts, vm)
    if (not chosen and not armor) or vm.unsupported:
        events.note("Peelback could not follow all compiled Python steps. Names and texts are available.")
        if vm.unsupported_at:
            events.note("Compiled code stopped at " + ", ".join(list(vm.unsupported_at)[:4]) + ".")
    return result


def readable(name, events, codes, names, texts, vm):
    lines = [f"# {name}", "# Names: " + ", ".join(n for n in names if n.isprintable())[:8000], ""]
    for code in codes[:1000] if vm.minor else ():
        key = id(code)
        lines.append(f"def {code['qualname'][:160]} (line {code['line']}):")
        for offset, descriptions in sorted(vm.listing.get(key, {}).items()):
            for line in descriptions:
                lines.append(f"  {offset * 2:5}  {line}")
        if key not in vm.listing:
            lines.append("         # Instructions from an unvisited function")
            body, _ = vm.decoded[key]
            for offset, (op, arg, detail, _, target) in islice(body.items(), 60):
                operand = f" {display(detail)}" if detail is not None else f" {arg}" if arg else ""
                if target is not None:
                    operand = f" to {target * 2}"
                lines.append(f"  {offset * 2:5}  {op}{operand}")
        lines.append("")
        if len(lines) > 6000:
            break
    lines.append("# Texts and bytes")
    for item in texts:
        if isinstance(item, bytes) and len(item) >= 64:
            events.layer("constant.bin", item, "data in the compiled code", None)
        if len(lines) < 7000:
            lines.append(repr(item[:1000]) + (f"  # {len(item):,} total" if len(item) > 1000 else ""))
    events.readable("readable.txt" if vm.minor else "strings.txt", "\n".join(lines).encode("utf-8", "backslashreplace"))


def bundled_python(scripts, archives, pyver, encrypted, deadline):
    """Label entry scripts with their version. The PYZ TOC alone cannot identify who wrote a module."""
    minor = pyver % (100 if pyver >= 300 else 10) if isinstance(pyver, int) else None
    magic = next((blob[4:8] for blob in archives if blob.startswith(b"PYZ\0") and bytecode_version(blob[4:8] + bytes(12))), b"")
    if not magic and minor in MAGICS:
        magic = MAGICS[minor].to_bytes(2, "little") + b"\r\n"
    header = magic + bytes(12) if magic else b""
    minor = int(bytecode_version(header)[2:]) if header and bytecode_version(header) in {f"3.{n}" for n in OPS} else None
    pending = set()

    def step():
        if time.monotonic() > deadline:
            raise Cut

    budget = SimpleNamespace(step=step)

    def imports(data, package, application=False):
        if len(data) > 4 * 1024 * 1024:
            return
        parsed = Marshal(data, minor, deadline)
        root = parsed.read()
        if not isinstance(root, Compiled):
            return
        if application and re.search(r"(?i)(?:site|dist)-packages|(?:^|[/\\])python\d+[/\\]lib[/\\]", root["file"]):
            return
        if minor in OPS:
            for code in parsed.codes:
                ops, _ = instructions(code, minor, budget)
                prefix = ""
                previous = []
                for op, _, detail, _, _ in ops.values():
                    if op == "IMPORT_NAME":
                        level = previous[-2] if len(previous) == 2 and isinstance(previous[-2], int) else 0
                        parts = package.split(".") if package else []
                        base = parts[:len(parts) - level + 1] if 0 < level <= len(parts) else []
                        prefix = ".".join([*base, detail] if detail else base)
                        add(prefix)
                    elif op == "IMPORT_FROM" and prefix:
                        add(prefix + "." + detail)
                    previous = [*previous[-1:], detail if op in ("LOAD_CONST", "LOAD_SMALL_INT") else None]
        return root

    def add(module):
        if not 0 < len(module) <= 160 or module.split(".")[0] in PYZ_LIBRARIES or module.startswith(("pyiboot", "pyimod", "pyi_rth_")):
            return
        while module and len(pending) < 4000:
            pending.add(module)
            module = module.rpartition(".")[0]

    for name, data, saved in scripts:
        yield name, header + data, saved if not header else None
        if header and not encrypted:
            try:
                imports(data, "")
            except (ValueError, IndexError, TypeError, Cut):
                pass
    if not header or encrypted or not pending or minor not in OPS:
        return
    entries = {}
    for blob in archives:
        if time.monotonic() > deadline or len(blob) < 13 or blob[:8] != b"PYZ\0" + magic or blob[12] == 1:
            continue
        toc = int.from_bytes(blob[8:12], "big")
        if not 12 < toc < len(blob) or len(blob) - toc > 8 * 1024 * 1024:
            continue
        try:
            table = Marshal(blob[toc:], deadline=deadline).read()
        except (ValueError, TypeError, IndexError):
            continue
        pairs = table.items() if isinstance(table, dict) else table if isinstance(table, (tuple, list)) else ()
        for pair in pairs:
            if not isinstance(pair, (list, tuple)) or len(pair) != 2:
                continue
            name, info = pair
            if (isinstance(name, str) and len(name) <= 160 and re.fullmatch(r"[\w.]+", name) and isinstance(info, tuple)
                    and len(info) == 3 and all(type(n) is int for n in info)):
                kind, off, size = info
                if kind in (0, 1) and 12 <= off < off + size <= toc:
                    entries[name] = blob, off, size, kind
    remaining, seen = 16 * 1024 * 1024, set()
    # Provenance is often stripped at build time. Follow imports from entry points, with a small module budget.
    while pending and remaining and len(seen) < 40 and time.monotonic() < deadline:
        name = min(pending)
        pending.remove(name)
        if name in seen or name not in entries:
            continue
        seen.add(name)
        blob, off, size, kind = entries[name]
        try:
            stored = memoryview(blob)[off:off + size]
            inflater = zlib.decompressobj()
            data = inflater.decompress(stored, min(remaining, 4 * 1024 * 1024) + 1)
            remaining = max(0, remaining - len(data))
            if not inflater.eof or inflater.unused_data or not remaining or len(data) > 4 * 1024 * 1024:
                continue
            if not imports(data, name if kind else name.rpartition(".")[0], application=True):
                continue
        except (zlib.error, ValueError, IndexError, TypeError, Cut):
            continue
        yield name + ".pyc", header + data, None



class Machine:
    def __init__(self, reader, minor, decoded):
        self.reader, self.minor, self.decoded = reader, minor, decoded
        self.listing, self.listed, self.unsupported = {}, 0, False
        self.unsupported_at = {}
        self.outside_handlers = set()

    def add(self, code, offset, line):
        if self.listed >= 6000:
            return
        lines = self.listing.setdefault(id(code), {}).setdefault(offset, [])
        line = line[:1500]
        if len(lines) < 3 and line not in lines:
            lines.append(line)
            self.listed += 1

    def function(self, code, scope):
        if not isinstance(code, Compiled) or id(code) not in self.decoded:
            raise Unsupported("function")
        made = ByteFunction(self, code, scope)
        if len(self.reader.functions) < 20_000:
            self.reader.functions.append(made)
        return made

    def invoke(self, function, args, kwargs, scope):
        reader = self.reader
        if isinstance(function, Builtin):
            if function.name == "__build_class__" and len(args) >= 2 and isinstance(args[0], ByteFunction):
                body, name, *bases = args
                cls = Class(str(name), bases, {})
                body.calls += 1
                self.frame(body.code, Scope(cls.names, body.scope, cls), body.closure)
                return cls
            return reader.builtin(function.name, args, kwargs, scope)
        return reader.call(function, args, kwargs)

    def context(self, what, name):
        reader = self.reader
        if isinstance(what, File):
            if name == "__enter__":
                return Real("file.__enter__", lambda: what)
            return Real("file.__exit__", lambda *args: reader.close(what))
        if isinstance(what, Instance) and reader.special(what, name):
            return reader.member(what, name)
        if name == "__enter__":
            return Real("context.__enter__", lambda: what)
        return Real("context.__exit__", lambda *args: None)

    def frame(self, code, scope, closure=()):
        reader = self.reader
        if reader.depth >= MAX_DEPTH:
            raise Raised(Error("RecursionError"))
        reader.depth += 1
        before = reader.doubt
        try:
            return self.run(code, scope, closure)
        finally:
            reader.depth -= 1
            reader.doubt = before

    def run(self, code, scope, closure):
        reader, minor = self.reader, self.minor
        body, handlers = self.decoded[id(code)]
        names, globals_ = scope.names, reader.globals_of(scope)
        cells = {n: Cell(names.get(n, MISSING)) for n in code["cells"]}
        cells.update(zip(code["free"], closure))
        if scope.owner is not None and "__class__" in cells and cells["__class__"].value is MISSING:
            cells["__class__"].value = scope.owner
        blocks, stack, keywords, yielded = [], [], (), []
        exception = None
        waiting, explored = {}, {}
        pos, stop = 0, None
        forks = 0

        def load(name, local=False):
            value = names.get(name, MISSING) if local else MISSING
            if value is not MISSING:
                return value
            if name in cells and cells[name].value is not MISSING:
                return cells[name].value
            return reader.load(name, scope) if not local else Unknown(name)

        def store(name, value):
            if value is NULL:
                names.pop(name, None)
            else:
                names[name] = value
            if name in cells:
                cells[name].value = value if value is not NULL else MISSING

        def take(n):
            if not 0 <= n <= len(stack):
                raise Unsupported("stack")
            if not n:
                return []
            got = stack[-n:]
            del stack[-n:]
            return got

        def spread(value, count=0):
            if count > MAX_WORDS:
                raise Cut
            if isinstance(value, Unknown):
                return [value] * count if isinstance(value, Remote) else [Unknown(f"{value.name}[{n}]") for n in range(count)]
            return list(reader.each(value))

        def substore(owner, key, value=MISSING):
            if isinstance(key, Unknown):
                return
            if isinstance(owner, (list, dict, bytearray)):
                if value is MISSING:
                    del owner[key]
                else:
                    owner[key] = value
            elif isinstance(owner, Instance) and reader.special(owner, "__setitem__") and value is not MISSING:
                reader.call_special(owner, "__setitem__", key, value)

        def saved(operands):
            # Aliases in the program must still point to the same list, dictionary or cell after rollback.
            pending = [names, globals_, scope.owner, *cells.values(), *operands]
            changes, seen, room = {}, set(), 8192
            while pending:
                value = pending.pop()
                key = id(value)
                if key in seen:
                    continue
                seen.add(key)
                if isinstance(value, (dict, list, set, tuple, frozenset, bytearray)):
                    room -= len(value)
                    if room < 0:
                        raise Cut
                    if not isinstance(value, (tuple, frozenset)):
                        changes[key] = value, value.copy()
                    if isinstance(value, dict):
                        pending.extend(value.values())
                    elif not isinstance(value, bytearray):
                        pending.extend(value)
                elif isinstance(value, Cell):
                    changes[key] = value, value.value
                    pending.append(value.value)
                elif isinstance(value, (Instance, Class)):
                    pending.append(value.names)
                elif isinstance(value, ByteFunction):
                    pending.extend((value.scope.names, value.defaults, value.keywords, value.closure))
                elif isinstance(value, Bound):
                    pending.extend((value.function, value.instance))
            return changes, reader.files.copy(), {file: (file.written.copy(), file.position) for file in reader.open_files}

        def restore(state):
            changes, files, opened = state
            reader.files.clear()
            reader.files.update(files)
            reader.open_files[:] = list(opened)
            for file, (written, position) in opened.items():
                file.written[:], file.position = written, position
            for value, snapshot in changes.values():
                if isinstance(value, (list, bytearray)):
                    value[:] = snapshot
                elif isinstance(value, Cell):
                    value.value = snapshot
                else:
                    value.clear()
                    value.update(snapshot)

        def fork(target, other_stack, other_blocks=None, until=None):
            nonlocal forks
            site = pos, target, until
            if explored.get(site, 0) >= MAX_TURNS:
                return
            explored[site] = explored.get(site, 0) + 1
            if forks >= MAX_FORKS:
                self.unsupported = True
                self.unsupported_at["the branch limit"] = None
                return
            forks += 1
            held, doubt = saved(other_stack), reader.doubt
            reader.doubt += 1
            try:
                result = walk(target, other_stack, blocks.copy() if other_blocks is None else other_blocks, keywords, exception, until)
                return (saved(other_stack), other_stack) if result is STOP else None
            except (Jump, Raised):
                pass
            finally:
                for file in reader.open_files[:]:
                    if file not in held[2]:
                        reader.close(file)
                restore(held)
                reader.doubt = doubt

        def catches(value, wanted):
            if isinstance(value, Unknown) or isinstance(wanted, Unknown):
                return Unknown("exception type")
            kinds = {reader.name_of(item) for item in wanted if isinstance(wanted, tuple)} if isinstance(wanted, tuple) \
                else {reader.name_of(wanted)}
            name = value.name if isinstance(value, Error) else value.cls.name if isinstance(value, Instance) else reader.name_of(value)
            return name in kinds or name in ERRORS and any(issubclass(ERRORS[name], ERRORS[n]) for n in kinds if n in ERRORS)

        def handler(offset, value):
            if minor >= 11:
                for start, end, target, depth, last in handlers:
                    if start > offset:
                        return None
                    if offset < end:
                        if depth > len(stack):
                            return None
                        return target, stack[:depth] + ([offset] if last else []) + [value], blocks.copy()
                return None
            if not blocks:
                return None
            target, depth = blocks[-1]
            name = value.name if isinstance(value, Error) else "Exception"
            return target, stack[:depth] + [None, None, None, None, value, Builtin(name)], blocks[:-1]

        def walk(start, operands, active, named, caught, until=None):
            nonlocal stack, blocks, keywords, exception, pos, stop
            previous = stack, blocks, keywords, exception, pos, stop
            stack, blocks, keywords, exception, pos, stop = operands, active, named, caught, start, until
            try:
                return resume()
            finally:
                stack, blocks, keywords, exception, pos, stop = previous

        def call_at(op, arg):
            nonlocal keywords
            if op in ("CALL_KW", "CALL_FUNCTION_KW"):
                keywords = stack.pop()
            if op == "CALL_FUNCTION_EX":
                pairs = stack.pop() if minor >= 14 or arg & 1 else {}
                args, named = spread(stack.pop()), pairs if isinstance(pairs, dict) else {}
            else:
                values = take(arg)
                if not isinstance(keywords, tuple) or len(keywords) > len(values):
                    raise Unsupported("keyword arguments")
                split = len(values) - len(keywords)
                args, named = values[:split], dict(zip(keywords, values[split:]))
            keywords = ()
            if minor >= 13:
                function, inserted = take(2)
                if inserted is not NULL:
                    args.insert(0, inserted)
            elif minor >= 11:
                first, second = take(2)
                function = second if first is NULL else first
                if first is not NULL:
                    args.insert(0, second)
            else:
                function = stack.pop()
            if any(not isinstance(key, str) for key in named):
                raise TypeError("keywords must be strings")
            note = [display(item) for item in args[:12]]
            note.extend(f"{key[:120]}={display(value)}" for key, value in list(named.items())[:12])
            call = f"{display(function)}({', '.join(note)})"
            result = None
            try:
                result = self.invoke(function, args, named, scope)
                return result
            finally:
                self.add(code, pos, call + (f"  # returns {display(result)}" if isinstance(result, (bytes, str)) else ""))

        def resume():
            nonlocal pos, keywords, exception
            while True:
                if pos == stop:
                    return STOP
                reader.step()
                instruction = body.get(pos)
                if instruction is None:
                    raise Unsupported("instruction boundary")
                op, arg, detail, after, target = instruction
                before, old_stack = reader.outside, None
                if (handlers or blocks) and op.startswith("CALL") and op not in ("CALL_FINALLY",):
                    old_stack = stack.copy()
                try:
                    keep, result = operation(op, arg, detail, after, target)
                    if not keep:
                        return result
                    if before != reader.outside and old_stack is not None:
                        held = stack.copy()
                        stack[:] = old_stack
                        caught = handler(pos, Unknown("exception from a call"))
                        stack[:] = held
                        if caught and (id(code), caught[0]) not in self.outside_handlers:
                            self.outside_handlers.add((id(code), caught[0]))
                            fork(*caught)
                    pos = result
                    if len(stack) > max(8, code["stack"] + 8):
                        raise Unsupported("stack size")
                except Unsupported as error:
                    self.add(code, pos, f"# Could not follow {op} ({error})")
                    self.unsupported = True
                    self.unsupported_at[op] = None
                    return Unknown("compiled code")
                except (Raised, IndexError, ValueError, TypeError, AttributeError, KeyError, ArithmeticError, LookupError, OSError) as exc:
                    value = exc.value if isinstance(exc, Raised) else Error(type(exc).__name__, exc.args)
                    caught = handler(pos, value)
                    if not caught:
                        if isinstance(exc, Raised):
                            raise
                        raise Raised(value) from None
                    pos, operands, active = caught
                    stack[:], blocks[:] = operands, active
                    keywords = ()
                    exception = value

        def straight(start):
            for _ in range(64):
                if start not in body:
                    break
                yield start
                op, _, _, after, target = body[start]
                if op in JUMPS and target > start:
                    start = target
                elif target is None and not op.startswith(("RETURN", "RAISE", "RERAISE", "YIELD")):
                    start = after
                else:
                    break

        def same(a, b):
            return a is b or type(a) is type(b) and isinstance(a, PLAIN) and a == b

        def same_contents(a, b):
            if isinstance(a, dict):
                return a.keys() == b.keys() and all(same(value, b[k]) for k, value in a.items())
            if isinstance(a, list):
                return len(a) == len(b) and all(same(x, y) for x, y in zip(a, b))
            return same(a, b) or isinstance(a, set) and a == b

        def same_state(a, b):
            old, old_stack = a
            new, new_stack = b
            return (len(old_stack) == len(new_stack) and all(same(x, y) for x, y in zip(old_stack, new_stack))
                    and old[1] == new[1] and old[2] == new[2] and old[0].keys() == new[0].keys()
                    and all(same_contents(snapshot, new[0][key][1]) for key, (_, snapshot) in old[0].items()))

        def branch(test, target, after, want=True, keep=False, origin=None):
            if test is want:
                return target
            if test is not None:
                if keep:
                    stack.pop()
                return after
            possible = stack.copy()
            alternate = possible.copy()
            if keep:
                stack.pop()
            if target <= pos:
                slot = (pos, target)
                tries = waiting.get(slot, 0)
                waiting[slot] = tries + 1
                if not tries:
                    reader.on_order(origin, lambda: fork(target, possible))
                reader.doubt += 1
                return after
            right = set(straight(target)) if target >= after else ()
            join = next((point for point in straight(after) if point in right), None)
            if join is not None and not blocks and not any(a <= pos < b for a, b, _, _, _ in handlers) and not yielded:
                left = reader.on_order(origin, lambda: fork(target, possible, until=join))
                right = reader.on_order(origin, lambda: fork(after, stack.copy(), until=join))
                if left is not None and right is not None:
                    before, doubt = saved(stack), reader.doubt
                    try:
                        if not same_state(left, right):
                            restore(left[0])
                            fork(join, left[1])
                            doubt += 1
                    finally:
                        restore(before)
                    restore(right[0])
                    stack[:] = right[1]
                    reader.doubt = doubt
                    return join
            else:
                reader.on_order(origin, lambda: fork(target, possible))
                reader.doubt += 1
                return after
            reader.on_order(origin, lambda: fork(target, alternate))
            reader.doubt += 1
            return after

        def operation(op, arg, name, after, target):
            nonlocal keywords, exception
            if op in NOOP:
                return True, after
            if op in ("RETURN_VALUE", "RETURN_CONST"):
                value = stack.pop() if op == "RETURN_VALUE" else name
                if value is not None:
                    self.add(code, pos, f"return {display(value)}")
                if code["flags"] & 0x220:  # A generator, also an async one.
                    return False, iter(yielded)
                return False, value
            if op == "PUSH_NULL":
                stack.append(NULL)
            elif op == "RETURN_GENERATOR":
                stack.append(None)
            elif op in ("POP_TOP", "POP_ITER"):
                stack.pop()
            elif op == "COPY":
                stack.append(stack[-arg])
            elif op == "SWAP":
                stack[-1], stack[-arg] = stack[-arg], stack[-1]
            elif op in ("DUP_TOP", "DUP_TOP_TWO"):
                stack.extend(stack[-(1 if op == "DUP_TOP" else 2):])
            elif op.startswith("ROT_"):
                n = {"ROT_TWO": 2, "ROT_THREE": 3, "ROT_FOUR": 4}.get(op, arg)
                top = take(n)
                stack.extend(top[-1:] + top[:-1])
            elif op == "LOAD_CONST":
                stack.append(name)
            elif op == "LOAD_SMALL_INT":
                stack.append(arg)
            elif op == "LOAD_LOCALS":
                stack.append(names)
            elif op in ("LOAD_ASSERTION_ERROR", "LOAD_BUILD_CLASS"):
                stack.append(Builtin("AssertionError" if op == "LOAD_ASSERTION_ERROR" else "__build_class__"))
            elif op == "LOAD_COMMON_CONSTANT":
                stack.append(Builtin(("AssertionError", "NotImplementedError", "tuple", "all", "any")[arg]))
            elif op == "LOAD_GLOBAL":
                value = reader.load(name, Scope(globals_))
                if minor >= 13 and arg & 1:
                    stack.extend((value, NULL))
                elif minor >= 11 and arg & 1:
                    stack.extend((NULL, value))
                else:
                    stack.append(value)
            elif op == "LOAD_NAME":
                stack.append(load(name))
            elif op in LOCAL_OPS and op.startswith("LOAD"):
                stack.append(names.get(name, NULL) if op == "LOAD_FAST_AND_CLEAR" else cells[name]
                             if minor >= 13 and name in cells else load(name, True))
                if op == "LOAD_FAST_AND_CLEAR":
                    names.pop(name, None)
            elif op in PAIRED_OPS:
                first, second = name
                if op.startswith("STORE"):
                    store(first, stack.pop())
                    if op == "STORE_FAST_STORE_FAST":
                        store(second, stack.pop())
                    else:
                        stack.append(load(second, True))
                else:
                    stack.extend(cells[n] if minor >= 13 and n in cells else load(n, True) for n in name)
            elif op in ("LOAD_CLOSURE", "LOAD_DEREF", "LOAD_CLASSDEREF", "LOAD_FROM_DICT_OR_DEREF", "LOAD_FROM_DICT_OR_GLOBALS"):
                if op == "LOAD_CLOSURE":
                    stack.append(cells[name])
                elif op.startswith("LOAD_FROM_DICT"):
                    namespace = stack.pop()
                    stack.append(namespace[name] if isinstance(namespace, dict) and name in namespace else load(name))
                else:
                    stack.append(load(name))
            elif op in ("STORE_NAME", "STORE_DEREF", "STORE_GLOBAL", "STORE_FAST"):
                value = stack.pop()
                if op == "STORE_GLOBAL":
                    globals_[name] = value
                else:
                    store(name, value)
                self.add(code, pos, f"{name} = {display(value)}")
            elif op in ("DELETE_NAME", "DELETE_DEREF", "DELETE_FAST", "DELETE_GLOBAL"):
                if op == "DELETE_GLOBAL":
                    globals_.pop(name, None)
                else:
                    store(name, NULL)
            elif op == "SETUP_ANNOTATIONS":
                names.setdefault("__annotations__", {})
            elif op in ("LOAD_ATTR", "LOAD_METHOD", "LOAD_SUPER_ATTR", "LOAD_SPECIAL"):
                method = op == "LOAD_METHOD" or minor >= 12 and op in ("LOAD_ATTR", "LOAD_SUPER_ATTR") and arg & 1 or op == "LOAD_SPECIAL"
                owner = stack.pop()
                if op == "LOAD_SUPER_ATTR":
                    maker, cls = take(2)
                    owner = self.invoke(maker, [cls, owner], {}, scope)
                value = self.context(owner, ("__enter__", "__exit__", "__aenter__", "__aexit__")[arg]) if op == "LOAD_SPECIAL" \
                    else reader.member(owner, name)
                if method and 11 <= minor < 13:
                    stack.extend((NULL, value))
                elif method and minor >= 13:
                    stack.extend((value, NULL))
                else:
                    stack.append(value)
            elif op == "STORE_ATTR":
                value, owner = take(2)
                reader.set_member(owner, name, value)
                self.add(code, pos, f"{display(owner)}.{name} = {display(value)}")
            elif op == "DELETE_ATTR":
                owner = stack.pop()
                if isinstance(owner, (Class, Instance)):
                    owner.names.pop(name, None)
            elif op in ("BINARY_SUBSCR", "BINARY_SLICE") or op == "BINARY_OP" and arg == 26:
                if op == "BINARY_SLICE":
                    lo, hi = take(2)
                    stack.append(slice(lo, hi))
                owner, key = take(2)
                stack.append(reader.subscript(owner, key))
            elif op in ("STORE_SUBSCR", "DELETE_SUBSCR", "STORE_SLICE"):
                if op == "STORE_SLICE":
                    lo, hi = take(2)
                    stack.append(slice(lo, hi))
                owner, key = take(2)
                substore(owner, key, MISSING if op == "DELETE_SUBSCR" else stack.pop())
            elif op.startswith(("BINARY_", "INPLACE_")):
                left, right = take(2)
                kind = BINARY[arg % 13] if op == "BINARY_OP" and arg < 26 else OP_NAMES.get(op.partition("_")[2])
                if kind is None:
                    raise Unsupported(op)
                stack.append(reader.binary(kind, left, right, op.startswith("INPLACE_") or op == "BINARY_OP" and arg >= 13))
            elif op in UNARY:
                value = stack.pop()
                stack.append(value if isinstance(value, Unknown) else UNARY_OPERATORS[UNARY[op]](value))
            elif op in ("TO_BOOL", "UNARY_NOT"):
                value = stack.pop()
                test = reader.truth(value)
                stack.append(value if test is None else test if op == "TO_BOOL" else not test)
            elif op in ("COMPARE_OP", "IS_OP", "CONTAINS_OP"):
                left, right = take(2)
                if op == "COMPARE_OP" and minor == 8 and arg == 10:
                    stack.append(catches(exception if exception is not None else left, right))
                else:
                    comparison = COMPARE[arg >> (5 if minor >= 13 else 4 if minor == 12 else 0)] if op == "COMPARE_OP" \
                        else (ast.IsNot if arg else ast.Is) if op == "IS_OP" else (ast.NotIn if arg else ast.In)
                    stack.append(reader.compare(comparison, left, right))
            elif op.startswith(("POP_JUMP", "JUMP_IF")) and op != "JUMP_IF_NOT_EXC_MATCH":
                keep = op.endswith("_OR_POP")
                value = stack[-1] if keep else stack.pop()
                if op.endswith("_NONE"):
                    test = None if isinstance(value, Unknown) else (value is not None if "NOT_NONE" in op else value is None)
                    label = f"{display(value)} is {'not ' if 'NOT_NONE' in op else ''}None"
                else:
                    test = reader.truth(value)
                    label = f"{'' if 'FALSE' not in op else 'not '}{display(value)}"
                self.add(code, pos, f"if {label}: goto {target * 2}")
                return True, branch(test, target, after, "FALSE" not in op, keep, value)
            elif op in JUMPS:
                if target <= pos and reader.outside:
                    slot = (id(code), target)
                    previous = waiting.get(slot, (0, 0))
                    trips = previous[0] + (previous[1] != reader.outside)
                    waiting[slot] = trips, reader.outside
                    if trips >= MAX_TURNS * 80:
                        return False, Unknown("loop")
                return True, target
            elif op == "GET_AITER":
                value = stack.pop()
                stack.append(Unknown("async iterator") if isinstance(value, Instance) else
                             value if isinstance(value, Unknown) else reader.each(value))
            elif op == "GET_ANEXT":
                iterator, value = stack[-1], STOP
                if not isinstance(iterator, Unknown):
                    value = next(iterator, STOP)
                elif not waiting.get((pos, id(iterator))):
                    waiting[pos, id(iterator)] = 1
                    value = Unknown(f"{iterator.name} item")
                if value is STOP or isinstance(iterator, Unknown):
                    # The loop ends with an exception, and the instruction that takes it is where the program goes on.
                    end = handler(pos, Unknown("StopAsyncIteration"))
                    if not end or body[end[0]][0] != "END_ASYNC_FOR":
                        raise Unsupported(op)
                    beyond, rest = body[end[0]][3], stack[:-1]
                    if value is STOP:
                        stack[:], blocks[:] = rest, end[2]
                        return True, beyond
                    fork(beyond, rest, end[2])
                    reader.doubt += 1
                stack.append(value)
            elif op == "GET_ITER":
                value = stack.pop()
                stack.append(value if isinstance(value, Unknown) else reader.each(value))
            elif op == "FOR_ITER":
                iterator = stack[-1]
                if isinstance(iterator, Unknown):
                    slot = (pos, id(iterator))
                    empty = bool(waiting.get(slot))
                    waiting[slot] = 1
                    if not empty:
                        fork(target, stack[:-1] if minor <= 12 else stack.copy())
                        reader.doubt += 1
                        stack.append(Unknown(f"{iterator.name} item"))
                else:
                    value = next(iterator, STOP)
                    empty = value is STOP
                    if not empty:
                        stack.append(value)
                if empty:
                    if minor <= 12:
                        stack.pop()
                    return True, target
            elif op == "BUILD_SLICE":
                stack.append(slice(*take(arg)))
            elif op in ("BUILD_LIST", "BUILD_TUPLE", "BUILD_SET", "BUILD_STRING", "BUILD_MAP", "BUILD_CONST_KEY_MAP"):
                if op == "BUILD_MAP":
                    data = take(2 * arg)
                    made = dict(zip(data[::2], data[1::2]))
                elif op == "BUILD_CONST_KEY_MAP":
                    keys = stack.pop()
                    made = dict(zip(keys, take(arg)))
                else:
                    data = take(arg)
                    made = {"BUILD_LIST": list, "BUILD_TUPLE": tuple, "BUILD_SET": set, "BUILD_STRING": "".join}[op](data)
                stack.append(made)
            elif op in ("LIST_TO_TUPLE",):
                stack.append(tuple(stack.pop()))
            elif op.startswith("BUILD_") and "UNPACK" in op:
                items = take(arg)
                if op.startswith("BUILD_MAP"):
                    value = {k: v for item in items if isinstance(item, dict) for k, v in item.items()}
                else:
                    factory = list if op.startswith("BUILD_LIST") else set if op.startswith("BUILD_SET") else tuple
                    value = factory(v for item in items for v in reader.each(item))
                stack.append(value)
            elif op in ("LIST_APPEND", "LIST_EXTEND", "SET_ADD", "SET_UPDATE", "MAP_ADD", "DICT_MERGE", "DICT_UPDATE"):
                value = stack.pop()
                key = stack.pop() if op == "MAP_ADD" else None
                owner = stack[-arg]
                if op == "LIST_APPEND" and isinstance(owner, list):
                    owner.append(value)
                elif op == "LIST_EXTEND" and isinstance(owner, list):
                    owner.extend(spread(value))
                elif op == "SET_ADD" and isinstance(owner, set):
                    owner.add(value)
                elif op == "SET_UPDATE" and isinstance(owner, set):
                    owner.update(spread(value))
                elif op == "MAP_ADD" and isinstance(owner, dict):
                    owner[key] = value
                elif isinstance(owner, dict) and isinstance(value, dict):
                    owner.update(value)
            elif op in ("UNPACK_SEQUENCE", "UNPACK_EX"):
                value = stack.pop()
                if op == "UNPACK_EX":
                    left, right = arg & 255, arg >> 8
                    items = spread(value, left + right)
                    if len(items) < left + right:
                        raise ValueError("not enough values to unpack")
                    mid = len(items) - right
                    items = items[:left] + [items[left:mid]] + items[mid:]
                else:
                    items = spread(value, arg)
                    if len(items) != arg:
                        raise ValueError("wrong number of values to unpack")
                stack.extend(reversed(items))
            elif op == "FORMAT_VALUE":
                spec = stack.pop() if arg & 4 else ""
                value = stack.pop()
                value = reader.text(value, (str, str, repr, ascii)[arg & 3]) if arg & 3 else value
                stack.append(self.format(value, spec))
            elif op == "CONVERT_VALUE":
                stack.append(reader.text(stack.pop(), (str, str, repr, ascii)[arg]))
            elif op in ("FORMAT_SIMPLE", "FORMAT_WITH_SPEC"):
                spec = stack.pop() if op == "FORMAT_WITH_SPEC" else ""
                stack.append(self.format(stack.pop(), spec))
            elif op == "IMPORT_NAME":
                level, parts = take(2)
                module = "." * min(20, max(0, level)) + name if isinstance(level, int) else name
                reader.note_import(module)
                stack.append(Unknown(module if parts else module.partition(".")[0]))
                self.add(code, pos, f"import {module}")
            elif op == "IMPORT_FROM":
                stack.append(reader.member(stack[-1], name))
            elif op == "IMPORT_STAR":
                globals_.setdefault("*", []).append(reader.name_of(stack.pop()))
            elif op == "KW_NAMES":
                keywords = name
            elif op == "MAKE_FUNCTION":
                compiled = stack.pop()
                if minor < 11:
                    compiled = stack.pop()
                made = self.function(compiled, scope)
                if minor < 13:
                    for flag in (8, 4, 2, 1):
                        if arg & flag:
                            self.function_attribute(made, flag, stack.pop(), cells)
                stack.append(made)
            elif op == "SET_FUNCTION_ATTRIBUTE":
                value, function = take(2)
                self.function_attribute(function, arg, value, cells)
                stack.append(function)
            elif op.startswith("CALL") and op not in ("CALL_FINALLY", "CALL_INTRINSIC_1", "CALL_INTRINSIC_2"):
                stack.append(call_at(op, arg))
            elif op in ("BEFORE_WITH", "BEFORE_ASYNC_WITH", "SETUP_WITH", "SETUP_ASYNC_WITH"):
                owner = stack.pop()
                stack.append(self.context(owner, "__exit__"))
                if target is not None:
                    blocks.append((target, len(stack)))
                stack.append(self.invoke(self.context(owner, "__enter__"), [], {}, scope))
            elif op == "SETUP_FINALLY":
                blocks.append((target, len(stack)))
            elif op == "POP_BLOCK":
                blocks.pop()
            elif op == "BEGIN_FINALLY":
                stack.append(NULL)
            elif op in ("END_FINALLY", "POP_FINALLY"):
                top = stack.pop()
                if isinstance(top, int):
                    return True, top
                if isinstance(top, Builtin):
                    raise Raised(stack.pop())
            elif op == "CALL_FINALLY":
                stack.append(after)
                return True, target
            elif op == "PUSH_EXC_INFO":
                current = stack.pop()
                stack.extend((exception, current))
                exception = current
            elif op == "POP_EXCEPT":
                exception = stack.pop()
                if minor < 11:
                    take(2)
            elif op == "CHECK_EXC_MATCH":
                wanted = stack.pop()
                stack.append(catches(stack[-1], wanted))
            elif op == "JUMP_IF_NOT_EXC_MATCH":
                what, wanted = take(2)
                return True, branch(catches(exception if exception is not None else what, wanted), target, after, False)
            elif op == "WITH_EXCEPT_START":
                exit_ = stack[-(7 if minor < 11 else 5 if minor >= 14 else 4)]
                stack.append(self.invoke(exit_, [exception, None, None], {}, scope))
            elif op == "WITH_CLEANUP_START":
                exit_ = stack.pop(-2)
                self.invoke(exit_, [None, None, None], {}, scope)
                stack.append(None)
            elif op == "WITH_CLEANUP_FINISH":
                stack.pop()
            elif op == "RAISE_VARARGS":
                value = take(arg)[0] if arg else exception
                raise Raised(Error(value.name) if isinstance(value, Builtin) else value)
            elif op == "RERAISE":
                raise Raised(exception if exception is not None else stack.pop())
            elif op == "YIELD_VALUE":
                yielded.append(stack.pop())
                if len(yielded) >= 100_000:
                    raise Cut
                stack.append(None)
            elif op in ("SEND", "YIELD_FROM"):
                stack.pop()
                value = stack[-1]
                if minor < 12:
                    stack.pop()
                if code["flags"] & 0x280 or isinstance(value, Unknown):
                    stack.append(value)
                else:
                    yielded.extend(spread(value))
                    stack.append(None)
                if op == "SEND":
                    return True, target
            elif op == "END_SEND":
                stack.pop(-2)
            elif op == "GET_LEN":
                stack.append(reader.builtin("len", [stack[-1]], {}, scope))
            elif op in ("MATCH_MAPPING", "MATCH_SEQUENCE"):
                value = stack[-1]
                kinds = dict if op == "MATCH_MAPPING" else (list, tuple, range)
                stack.append(value if isinstance(value, Unknown) else isinstance(value, kinds))
            elif op == "MATCH_KEYS":
                owner, keys = stack[-2:]
                result = (owner if isinstance(owner, Unknown)
                          else tuple(owner[k] for k in keys) if isinstance(owner, dict) and all(k in owner for k in keys) else None)
                stack.append(result)
                if minor == 10:
                    stack.append(result if isinstance(result, Unknown) else result is not None)
            elif op == "MATCH_CLASS":
                value, kind, keys = take(3)
                result = reader.match_class(value, kind, arg, keys)
                stack.append(result)
                if minor == 10:
                    stack.append(result if isinstance(result, Unknown) else result is not None)
            elif op == "PRINT_EXPR":
                reader.builtin_print([stack.pop()], {}, scope)
            elif op == "CALL_INTRINSIC_1" and arg == 2:
                globals_.setdefault("*", []).append(reader.name_of(stack.pop()))
                stack.append(None)
            elif op == "CALL_INTRINSIC_1" and arg in (3, 4, 5, 6):
                if arg == 6:  # 3 to 5 only wrap an exception or a value, or are a plus sign.
                    if not isinstance(stack[-1], list):
                        raise Unsupported(op)
                    stack.append(tuple(stack.pop()))
            else:
                raise Unsupported(op)
            return True, after

        try:
            result = walk(0, [], [], (), None)
        except Unsupported:
            self.unsupported = True
            result = Unknown("compiled code")
        return result

    def format(self, value, spec):
        return self.reader.format_value(value, spec)

    @staticmethod
    def function_attribute(function, flag, value, cells):
        if not isinstance(function, ByteFunction):
            raise Unsupported("function attribute")
        if flag == 1:
            function.defaults = value
        elif flag == 2:
            function.keywords = value
        elif flag == 8:
            function.closure = tuple(item if isinstance(item, Cell) else cells.get(n, Cell(item))
                                     for n, item in zip(function.code["free"], value))
