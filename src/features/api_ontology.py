"""
Normalized functional Win32 API capability ontology (18 buckets) for CFG hooked nodes.

Explicitly drops CRT, C++ mangled symbols, runtime boilerplate, and A/W/Ex era
suffixes so inference captures functional Windows API capabilities without
re-introducing compiler/toolchain shortcuts.
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

import numpy as np

API_BUCKETS: Tuple[str, ...] = (
    "proc_exec",
    "proc_enum_thread",
    "proc_inject",
    "mem_virtual",
    "dyn_load",
    "file_io",
    "reg_persist",
    "svc_task",
    "net_http",
    "net_socket",
    "crypto_auth",
    "evasion_debug",
    "spy_hook_input",
    "sys_priv_token",
    "sys_info_env",
    "com_wmi_pipe",
    "ui_shell",
    "cli_console",
)
NUM_API_BUCKETS = len(API_BUCKETS)
GRAPH_API_DIM = NUM_API_BUCKETS + 1  # 18 binary presence/rate dims + log1p(mapped_api_count)
BUCKET_TO_IDX: Dict[str, int] = {name: idx for idx, name in enumerate(API_BUCKETS)}

# Prefix/stem rules applied AFTER normalize_api_name() (lowercase, Nt/Zw->nt, stripped A/W/Ex/@N)
_BUCKET_STEMS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("proc_inject", (
        "virtualallocex", "virtualprotectex", "writeprocessmemory", "readprocessmemory",
        "createremotethread", "ntwritevirtualmemory", "ntreadvirtualmemory", "ntcreatethread",
        "ntunmapviewofsection", "ntmapviewofsection", "queueuserapc", "ntqueueapcthread",
        "setthreadcontext", "getthreadcontext", "rtlcreateuserthread", "ntresumethread",
    )),
    ("proc_exec", (
        "createprocess", "winexec", "shellexecute", "openprocess",
        "ntcreateuserprocess", "ntcreateprocess", "ntopenprocess",
    )),
    ("proc_enum_thread", (
        "createthread", "suspendthread", "resumethread", "openthread", "terminatethread",
        "createtoolhelp32snapshot", "process32first", "process32next", "thread32first",
        "thread32next", "module32first", "module32next", "enumprocess", "ntquerysysteminformation",
        "ntqueryinformationprocess", "getexitcodeprocess", "getexitcodethread", "waitforsingleobject",
        "waitformultipleobjects",
    )),
    ("mem_virtual", (
        "virtualalloc", "virtualprotect", "virtualfree", "virtualquery",
        "createfilemapping", "mapviewoffile", "unmapviewoffile",
        "ntallocatevirtualmemory", "ntprotectvirtualmemory", "ntfreevirtualmemory",
    )),
    ("dyn_load", (
        "loadlibrary", "getprocaddress", "ldrloaddll", "ldrgetprocedureaddress",
        "adddlldirectory", "setdlldirectory",
    )),
    ("file_io", (
        "createfile", "readfile", "writefile", "deletefile", "copyfile", "movefile",
        "findfirstfile", "findnextfile", "findclose", "getfilesize", "setfilepointer",
        "gettemppath", "gettempfilename", "getmodulefilename", "createdirectory",
        "removedirectory", "setfileattributes", "getfileattributes", "flushfilebuffers",
        "ntcreatefile", "ntreadfile", "ntwritefile",
    )),
    ("reg_persist", (
        "regopenkey", "regcreatekey", "regsetvalue", "regqueryvalue", "regdelete",
        "regenum", "regclosekey", "reggetvalue", "shsetvalue", "shgetvalue",
        "ntsetvaluekey", "ntopenkey", "ntcreatekey", "ntqueryvaluekey",
    )),
    ("svc_task", (
        "openscmanager", "createservice", "openservice", "startservice", "controlservice",
        "deleteservice", "changeserviceconfig", "queryservicestatus", "enumservicesstatus",
    )),
    ("net_http", (
        "internetopen", "internetconnect", "internetreadfile", "internetclosehandle",
        "httpopenrequest", "httpsendrequest", "httpqueryinfo", "urldownloadto",
        "winhttpopen", "winhttpconnect", "winhttpopenrequest", "winhttpsendrequest",
        "winhttpreaddata", "winhttpreceiveresponse",
    )),
    ("net_socket", (
        "wsastartup", "wsacleanup", "wsasocket", "wsaconnect", "socket", "connect",
        "bind", "listen", "accept", "send", "recv", "sendto", "recvfrom",
        "getaddrinfo", "gethostbyname", "closesocket", "ioctlsocket", "setsockopt",
    )),
    ("crypto_auth", (
        "cryptacquirecontext", "cryptcreatehash", "crypthashdata", "cryptencrypt",
        "cryptdecrypt", "cryptderivekey", "cryptgenrandom", "cryptimportkey",
        "cryptdestroykey", "cryptreleasecontext", "cryptunprotectdata", "cryptprotectdata",
        "bcryptopenalgorithmprovider", "bcryptencrypt", "bcryptdecrypt", "bcryptgenrandom",
        "bcryptcreatehash", "bcryptfinishhash", "rtlgenrandom", "systemfunction036",
    )),
    ("evasion_debug", (
        "checkremotedebuggerpresent", "outputdebugstring",
        "ntsetinformationthread", "ntqueryinformationthread",
        "ntdelayexecution", "blockinput", "showwindow", "getforegroundwindow", "findwindow",
    )),
    ("spy_hook_input", (
        "setwindowshook", "unhookwindowshook", "getasynckeystate", "getkeystate",
        "getkeyboardstate", "bitblt", "stretchblt", "getdc", "getwindowdc",
        "createcompatibledc", "getclipboarddata", "openclipboard", "attachthreadinput",
    )),
    ("sys_priv_token", (
        "openprocesstoken", "openthreadtoken", "adjusttokenprivileges", "lookupprivilegevalue",
        "impersonateloggedonuser", "duplicatetoken", "gettokeninformation",
        "checktokenmembership", "exitwindowsex", "initiatesystemshutdown",
        "rtladjustprivilege", "ntopenprocesstoken",
    )),
    ("sys_info_env", (
        "getcomputername", "getusername", "getversion", "getsysteminfo", "getnativesysteminfo",
        "globalmemorystatus", "getlogicaldrive", "getdrivetype", "getsystemdirectory",
        "getwindowsdirectory", "getenvironmentvariable", "expandenvironmentstrings",
        "getdiskfreespace", "netusergetinfo", "netwkstagetinfo",
    )),
    ("com_wmi_pipe", (
        "coinitialize", "cocreateinstance", "couninitialize", "cosetproxyblanket",
        "createnamedpipe", "connectnamedpipe", "waitnamedpipe", "callnamedpipe",
        "transactnamedpipe", "oleinitialize", "sysallocstring",
    )),
    ("ui_shell", (
        "messagebox", "createwindow", "registerclass", "getmessage", "peekmessage",
        "dispatchmessage", "translatemessage", "dialogbox", "sendmessage", "postmessage",
        "loadicon", "loadcursor", "settimer", "defwindowproc", "updatewindow",
    )),
    ("cli_console", (
        "getstdhandle", "setstdhandle", "writeconsole", "readconsole", "getconsolemode",
        "setconsolemode", "allocconsole", "freeconsole", "attachconsole",
        "getcommandline", "commandlinetoargv", "setconsolectrlhandler",
    )),
)

_CRT_RUNTIME_EXACT = {
    "initterm", "fastfail", "memset", "memcpy", "memmove", "memcmp", "strlen", "strcmp",
    "strcpy", "strncpy", "malloc", "calloc", "realloc", "free", "exit", "cexit", "abort",
    "setusermatherr", "cspecifichandler", "unhandledexceptionfilter",
    "setunhandledexceptionfilter", "queryperformancecounter", "getsystemtimeasfiletime",
    "isprocessorfeaturepresent", "rtlcapturecontext", "rtllookupfunctionentry",
    "rtlvirtualunwind", "initializeslisthead", "getcurrentprocessid",
    "getcurrentthreadid", "getcurrentprocess", "getcurrentthread", "getlasterror",
    "setlasterror", "encodepointer", "decodepointer", "getcpinfo", "widechartomultibyte",
    "multibytetowidechar", "closehandle", "duplicatehandle", "initializecriticalsection",
    "entercriticalsection", "leavecriticalsection", "deletecriticalsection",
    "getprocessheap", "heapalloc", "heapfree", "heaprealloc", "heapsize", "heapcreate",
    "tlsalloc", "tlsgetvalue", "tlssetvalue", "tlsfree", "flsalloc", "flsgetvalue",
    "flssetvalue", "flsfree", "raiseexception", "addvectoredexceptionhandler",
    "removevectoredexceptionhandler", "getacp", "getoemcp", "getmodulehandle?stub",
    "interlockedincrement", "interlockeddecrement", "interlockedexchange",
    "interlockedcompareexchange", "terminateprocess", "ntterminateprocess",
    "isdebuggerpresent", "gettickcount", "sleep", "getmodulehandle", "freelibrary",
}

_AT_SUFFIX = re.compile(r"@\d+$")
_EX_AW_SUFFIX = re.compile(r"(exa|exw|ex|a|w)$")


def normalize_api_name(raw_name: str) -> str:
    """Normalize a Win32 symbol name (strip decoration, Zw->Nt, trailing Ex/A/W), or '' for CRT/C++/placeholders."""
    s = str(raw_name or "").strip()
    if not s or s.startswith(("?", "Unresolvable", "PathTerminator", "DeadBeef", "Ordinal_")):
        return ""
    if "!" in s:
        s = s.split("!", 1)[1]
    s = _AT_SUFFIX.sub("", s).lstrip("_")
    low = s.lower()
    if low.startswith("__"):
        low = low.lstrip("_")
    if low.startswith("imp_"):
        low = low[4:]
    if not low or low in _CRT_RUNTIME_EXACT:
        return ""
    if low.startswith("zw") and len(low) > 2 and s[2:3].isupper():
        low = "nt" + low[2:]
    # Strip trailing A/W/Ex/ExA/ExW only on Win32-length stems (avoid mangling short names like 'send'/'bind')
    if len(low) > 6:
        low_stripped = _EX_AW_SUFFIX.sub("", low)
        if len(low_stripped) >= 4:
            low = low_stripped
    if low in _CRT_RUNTIME_EXACT:
        return ""
    return low


def map_api_to_bucket(raw_name: str) -> Optional[int]:
    """Map raw CFG hooked function_name to one of the 18 functional bucket indices, or None."""
    norm = normalize_api_name(raw_name)
    if not norm:
        return None
    for bucket_name, stems in _BUCKET_STEMS:
        for stem in stems:
            if norm.startswith(stem):
                return BUCKET_TO_IDX[bucket_name]
    return None


def extract_cfg_api_features(nodes: List[dict]) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Return (hooked_node_indices [H], hooked_bucket_ids [H], graph_summary [19])."""
    hooked_idx: List[int] = []
    bucket_ids: List[int] = []
    counts = np.zeros(NUM_API_BUCKETS, dtype=np.float32)

    for idx, node in enumerate(nodes):
        if not node.get("is_hooked"):
            continue
        b_id = map_api_to_bucket(node.get("function_name", ""))
        if b_id is not None:
            hooked_idx.append(idx)
            bucket_ids.append(b_id)
            counts[b_id] += 1.0

    # Binary presence [18] + scaled total mapped API richness [1] -> 19 dims
    graph_vec = np.zeros(GRAPH_API_DIM, dtype=np.float32)
    graph_vec[:NUM_API_BUCKETS] = (counts > 0).astype(np.float32)
    graph_vec[NUM_API_BUCKETS] = float(np.log1p(counts.sum()) / 6.0)
    return (
        np.asarray(hooked_idx, dtype=np.int32),
        np.asarray(bucket_ids, dtype=np.int32),
        graph_vec,
    )
