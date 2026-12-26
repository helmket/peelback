"""Guest COM objects and the Windows services that unpacking stubs use through them."""

from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timezone
from itertools import islice
import fnmatch
import ntpath
import re
import struct
import uuid
from urllib.parse import urlsplit
from xml.etree import ElementTree

import unpack_desktop as pc
from unpack_carve import is_dll
from unpack_start import ASSOCIATED, process_candidates, shortcut_target
from unpack_win32io import MAX_DISK, OS_VERSION, PROCESS_ID, WINDOWS_DIR, _task_xml

S_FALSE = 1
E_NOTIMPL, E_NOINTERFACE, E_POINTER, E_FAIL = 0x80004001, 0x80004002, 0x80004003, 0x80004005
E_ACCESSDENIED, E_OUTOFMEMORY, E_INVALIDARG = 0x80070005, 0x8007000E, 0x80070057
CLASS_E_NOAGGREGATION, REGDB_E_CLASSNOTREG = 0x80040110, 0x80040154
DISP_E_UNKNOWNINTERFACE, DISP_E_MEMBERNOTFOUND, DISP_E_PARAMNOTFOUND = 0x80020001, 0x80020003, 0x80020004
DISP_E_TYPEMISMATCH, DISP_E_UNKNOWNNAME, DISP_E_BADINDEX, DISP_E_BADPARAMCOUNT = 0x80020005, 0x80020006, 0x8002000B, 0x8002000E
DISP_E_ARRAYISLOCKED = 0x8002000D
WBEM_E_NOT_FOUND, WBEM_E_INVALID_NAMESPACE, WBEM_E_INVALID_CLASS = 0x80041002, 0x8004100E, 0x80041010
WBEM_E_INVALID_QUERY, WBEM_E_INVALID_QUERY_TYPE, WBEM_E_INVALID_METHOD = 0x80041017, 0x80041018, 0x8004102E
VT_EMPTY, VT_NULL, VT_I2, VT_I4, VT_BSTR, VT_DISPATCH, VT_ERROR, VT_BOOL, VT_VARIANT, VT_UNKNOWN = 0, 1, 2, 3, 8, 9, 10, 11, 12, 13
VT_UI1, VT_UI2, VT_UI4, VT_I8, VT_UI8 = 17, 18, 19, 20, 21
VT_ARRAY, VT_BYREF = 0x2000, 0x4000
NUMBER_FORMAT = {VT_I2: 'h', VT_I4: 'i', VT_ERROR: 'i', VT_BOOL: 'h', VT_UI1: 'B', VT_UI2: 'H', VT_UI4: 'I',
                 VT_I8: 'q', VT_UI8: 'Q', 4: 'f', 5: 'd', 7: 'd'}
MAX_OBJECTS, MAX_ITEMS, MAX_TEXT = 1024, 128, 32768
DWORD = 0xffffffff
NULL_GUID = bytes(16)


@dataclass(frozen=True)
class Method:
    name: str
    count: int
    variants: tuple
    wide: tuple = ()  # Parameters of 64 bits, which take two slots on x86.

    @property
    def slots32(self):
        return 1 + self.count + 3 * len(self.variants) + len(self.wide)


@dataclass(frozen=True)
class Interface:
    iid: bytes
    bases: tuple
    methods: tuple


INTERFACES = {}
METHODS = {}


def _interface(name, iid, base, methods):
    parent = INTERFACES.get(base)
    slots = list(parent.methods) if parent else []
    for slot in methods.split():
        method, count, *places = slot.split(':')
        slots.append(Method(method, int(count), *(tuple(map(int, place)) for place in places or ('',))))
    bases = (base, *parent.bases) if parent else ()
    INTERFACES[name] = Interface(uuid.UUID(iid).bytes_le if iid else b'', bases, tuple(slots))
    METHODS.update((f'{name}::{slot.name}', slot) for slot in slots)


# Vtable order and by-value VARIANT parameters follow the Windows headers.
_interface("IUnknown", "00000000-0000-0000-c000-000000000046", "",
           "QueryInterface:2 AddRef:0 Release:0")
_interface("IClassFactory", "00000001-0000-0000-c000-000000000046", "IUnknown",
           "CreateInstance:3 LockServer:1")
_interface("IDispatch", "00020400-0000-0000-c000-000000000046", "IUnknown",
           "GetTypeInfoCount:1 GetTypeInfo:3 GetIDsOfNames:5 Invoke:8")
_interface("IEnumVARIANT", "00020404-0000-0000-c000-000000000046", "IUnknown",
           "Next:3 Skip:1 Reset:0 Clone:1")
_interface("IWbemLocator", "dc12a687-737f-11cf-884d-00aa004b2e24", "IUnknown",
           "ConnectServer:8")
_interface("IWbemServices", "9556dc99-828c-11cf-a37e-00aa003240c7", "IUnknown",
           "OpenNamespace:5 CancelAsyncCall:1 QueryObjectSink:2 GetObject:5 GetObjectAsync:4 PutClass:4 "
           "PutClassAsync:4 DeleteClass:4 DeleteClassAsync:4 CreateClassEnum:4 CreateClassEnumAsync:4 PutInstance:4 "
           "PutInstanceAsync:4 DeleteInstance:4 DeleteInstanceAsync:4 CreateInstanceEnum:4 CreateInstanceEnumAsync:4 "
           "ExecQuery:5 ExecQueryAsync:5 ExecNotificationQuery:5 ExecNotificationQueryAsync:5 ExecMethod:7 "
           "ExecMethodAsync:6")
_interface("IWbemClassObject", "dc12a681-737f-11cf-884d-00aa004b2e24", "IUnknown",
           "GetQualifierSet:1 Get:5 Put:4 Delete:1 GetNames:4 BeginEnumeration:1 Next:5 EndEnumeration:0 "
           "GetPropertyQualifierSet:2 Clone:1 GetObjectText:2 SpawnDerivedClass:2 SpawnInstance:2 CompareTo:2 "
           "GetPropertyOrigin:2 InheritsFrom:1 GetMethod:4 PutMethod:4 DeleteMethod:1 BeginMethodEnumeration:1 "
           "NextMethod:4 EndMethodEnumeration:0 GetMethodQualifierSet:2 GetMethodOrigin:2")
_interface("IEnumWbemClassObject", "027947e1-d731-11ce-a357-000000000001", "IUnknown",
           "Reset:0 Next:4 NextAsync:2 Clone:1 Skip:2")
_interface("IWbemContext", "44aca674-e8fc-11d0-a07c-00c04fb68820", "IUnknown",
           "Clone:1 GetNames:2 BeginEnumeration:1 Next:3 EndEnumeration:0 SetValue:3 GetValue:3 DeleteValue:2 "
           "DeleteAll:0")
_interface("ITaskService", "2faba4c7-4da9-4013-9697-20cc3fd40f85", "IDispatch",
           "GetFolder:2 GetRunningTasks:2 NewTask:2 Connect:4:0123 get_Connected:1 get_TargetServer:1 "
           "get_ConnectedUser:1 get_ConnectedDomain:1 get_HighestVersion:1")
_interface("ITaskFolder", "8cfac062-a080-4c15-9a88-aa7c2af80dfc", "IDispatch",
           "get_Name:1 get_Path:1 GetFolder:2 GetFolders:2 CreateFolder:3:1 DeleteFolder:2 GetTask:2 GetTasks:2 "
           "DeleteTask:2 RegisterTask:8:346 RegisterTaskDefinition:8:346 GetSecurityDescriptor:2 "
           "SetSecurityDescriptor:2")
_interface("ITaskDefinition", "f5bc8fc5-536d-4f77-b852-fbc1356fdeb6", "IDispatch",
           "get_RegistrationInfo:1 put_RegistrationInfo:1 get_Triggers:1 put_Triggers:1 get_Settings:1 "
           "put_Settings:1 get_Data:1 put_Data:1 get_Principal:1 put_Principal:1 get_Actions:1 put_Actions:1 "
           "get_XmlText:1 put_XmlText:1")
_interface("IActionCollection", "02820e19-7b98-4ed2-b2e8-fdccceff619b", "IDispatch",
           "get_Count:1 get_Item:2 get__NewEnum:1 get_XmlText:1 put_XmlText:1 Create:2 Remove:1:0 Clear:0 "
           "get_Context:1 put_Context:1")
_interface("IAction", "bae54997-48b1-4cbe-9965-d6be263ebea4", "IDispatch",
           "get_Id:1 put_Id:1 get_Type:1")
_interface("IExecAction", "4c3d624d-fd6b-49a3-b9b7-09cb3cd3f047", "IAction",
           "get_Path:1 put_Path:1 get_Arguments:1 put_Arguments:1 get_WorkingDirectory:1 put_WorkingDirectory:1")
_interface("IRegisteredTask", "9c86f320-dee3-4dd1-b972-a303f26b061e", "IDispatch",
           "get_Name:1 get_Path:1 get_State:1 get_Enabled:1 put_Enabled:1 Run:2:0 RunEx:5:0 GetInstances:2 "
           "get_LastRunTime:1 get_LastTaskResult:1 get_NumberOfMissedRuns:1 get_NextRunTime:1 get_Definition:1 "
           "get_Xml:1 GetSecurityDescriptor:2 SetSecurityDescriptor:2 Stop:1 GetRunTimes:4")
_interface("IRunningTask", "653758fb-7b9a-4f1e-a471-beeb8e9b834e", "IDispatch",
           "get_Name:1 get_InstanceGuid:1 get_Path:1 get_State:1 get_CurrentAction:1 Stop:0 Refresh:0 "
           "get_EnginePID:1")
_interface("IRegistrationInfo", "416d8b73-cb41-4ea1-805c-9be9a5ac4a74", "IDispatch",
           "get_Description:1 put_Description:1 get_Author:1 put_Author:1 get_Version:1 put_Version:1 get_Date:1 "
           "put_Date:1 get_Documentation:1 put_Documentation:1 get_XmlText:1 put_XmlText:1 get_URI:1 put_URI:1 "
           "get_SecurityDescriptor:1 put_SecurityDescriptor:1:0 get_Source:1 put_Source:1")
_interface("ITaskSettings", "8fd4711d-2d02-4c8c-87e3-eff699de127e", "IDispatch",
           "get_AllowDemandStart:1 put_AllowDemandStart:1 get_RestartInterval:1 put_RestartInterval:1 "
           "get_RestartCount:1 put_RestartCount:1 get_MultipleInstances:1 put_MultipleInstances:1 "
           "get_StopIfGoingOnBatteries:1 put_StopIfGoingOnBatteries:1 get_DisallowStartIfOnBatteries:1 "
           "put_DisallowStartIfOnBatteries:1 get_AllowHardTerminate:1 put_AllowHardTerminate:1 "
           "get_StartWhenAvailable:1 put_StartWhenAvailable:1 get_XmlText:1 put_XmlText:1 "
           "get_RunOnlyIfNetworkAvailable:1 put_RunOnlyIfNetworkAvailable:1 get_ExecutionTimeLimit:1 "
           "put_ExecutionTimeLimit:1 get_Enabled:1 put_Enabled:1 get_DeleteExpiredTaskAfter:1 "
           "put_DeleteExpiredTaskAfter:1 get_Priority:1 put_Priority:1 get_Compatibility:1 put_Compatibility:1 "
           "get_Hidden:1 put_Hidden:1 get_IdleSettings:1 put_IdleSettings:1 get_RunOnlyIfIdle:1 put_RunOnlyIfIdle:1 "
           "get_WakeToRun:1 put_WakeToRun:1 get_NetworkSettings:1 put_NetworkSettings:1")
_interface("IPrincipal", "d98d51e5-c9b4-496a-a9c1-18980261cf0f", "IDispatch",
           "get_Id:1 put_Id:1 get_DisplayName:1 put_DisplayName:1 get_UserId:1 put_UserId:1 get_LogonType:1 "
           "put_LogonType:1 get_GroupId:1 put_GroupId:1 get_RunLevel:1 put_RunLevel:1")
_interface("ITriggerCollection", "85df5081-1b24-4f32-878a-d9d14df4cb77", "IDispatch",
           "get_Count:1 get_Item:2 get__NewEnum:1 Create:2 Remove:1:0 Clear:0")
_interface("ITrigger", "09941815-ea89-4b5b-89e0-2a773801fac3", "IDispatch",
           "get_Type:1 get_Id:1 put_Id:1 get_Repetition:1 put_Repetition:1 get_ExecutionTimeLimit:1 "
           "put_ExecutionTimeLimit:1 get_StartBoundary:1 put_StartBoundary:1 get_EndBoundary:1 put_EndBoundary:1 "
           "get_Enabled:1 put_Enabled:1")
_interface("ILogonTrigger", "72dade38-fae4-4b3e-baf4-5d009af02b1c", "ITrigger",
           "get_Delay:1 put_Delay:1 get_UserId:1 put_UserId:1")
_interface("ITimeTrigger", "b45747e0-eba7-4276-9f29-85c5bb300006", "ITrigger",
           "get_RandomDelay:1 put_RandomDelay:1")
_interface("IBootTrigger", "2a9c35da-d357-41f4-bbc1-207ac1b1f3cb", "ITrigger",
           "get_Delay:1 put_Delay:1")
_interface("IShellLinkW", "000214f9-0000-0000-c000-000000000046", "IUnknown",
           "GetPath:4 GetIDList:1 SetIDList:1 GetDescription:2 SetDescription:1 GetWorkingDirectory:2 "
           "SetWorkingDirectory:1 GetArguments:2 SetArguments:1 GetHotkey:1 SetHotkey:1 GetShowCmd:1 SetShowCmd:1 "
           "GetIconLocation:3 SetIconLocation:2 SetRelativePath:2 Resolve:2 SetPath:1")
_interface("IShellLinkA", "000214ee-0000-0000-c000-000000000046", "IUnknown",
           "GetPath:4 GetIDList:1 SetIDList:1 GetDescription:2 SetDescription:1 GetWorkingDirectory:2 "
           "SetWorkingDirectory:1 GetArguments:2 SetArguments:1 GetHotkey:1 SetHotkey:1 GetShowCmd:1 SetShowCmd:1 "
           "GetIconLocation:3 SetIconLocation:2 SetRelativePath:2 Resolve:2 SetPath:1")
_interface("IPersist", "0000010c-0000-0000-c000-000000000046", "IUnknown",
           "GetClassID:1")
_interface("IPersistFile", "0000010b-0000-0000-c000-000000000046", "IPersist",
           "IsDirty:0 Load:2 Save:2 SaveCompleted:1 GetCurFile:1")
_interface("IBackgroundCopyManager", "5ce34c0d-0dc9-4c1f-897c-daa1b78cee7c", "IUnknown",
           "CreateJob:4 GetJob:2 EnumJobs:2 GetErrorDescription:3")
_interface("IBackgroundCopyJob", "37668d37-507e-4160-9316-26306d150b12", "IUnknown",
           "AddFileSet:2 AddFile:2 EnumFiles:1 Suspend:0 Resume:0 Cancel:0 Complete:0 GetId:1 GetType:1 "
           "GetProgress:1 GetTimes:1 GetState:1 GetError:1 GetOwner:1 SetDisplayName:1 GetDisplayName:1 "
           "SetDescription:1 GetDescription:1 SetPriority:1 GetPriority:1 SetNotifyFlags:1 GetNotifyFlags:1 "
           "SetNotifyInterface:1 GetNotifyInterface:1 SetMinimumRetryDelay:1 GetMinimumRetryDelay:1 "
           "SetNoProgressTimeout:1 GetNoProgressTimeout:1 GetErrorCount:1 SetProxySettings:3 GetProxySettings:3 "
           "TakeOwnership:0")
_interface("IXMLHTTPRequest", "ed8c108d-4349-11d2-91a4-00c04f7969e8", "IDispatch",
           "open:5:234 setRequestHeader:2 getResponseHeader:2 getAllResponseHeaders:1 send:1:0 abort:0 get_status:1 "
           "get_statusText:1 get_responseXML:1 get_responseText:1 get_responseBody:1 get_responseStream:1 "
           "get_readyState:1 put_onreadystatechange:1")
_interface("IShellDispatch", "d8f015c0-c278-11ce-a49e-444553540000", "IDispatch",
           "get_Application:1 get_Parent:1 NameSpace:2:0 BrowseForFolder:5:3 Windows:1 Open:1:0 Explore:1:0 "
           "MinimizeAll:0 UndoMinimizeALL:0 FileRun:0 CascadeWindows:0 TileVertically:0 TileHorizontally:0 "
           "ShutdownWindows:0 Suspend:0 EjectPC:0 SetTime:0 TrayProperties:0 Help:0 FindFiles:0 FindComputer:0 "
           "RefreshMenu:0 ControlPanelItem:1")
_interface("IShellDispatch2", "a4c6892c-3ba9-11d2-9dea-00c04fb16162", "IShellDispatch",
           "IsRestricted:3 ShellExecute:5:1234 FindPrinter:3 GetSystemInformation:2 ServiceStart:3:1 ServiceStop:3:1 "
           "IsServiceRunning:2 CanStartStopService:2 ShowBrowserBar:3:1")
_interface("ISWbemLocator", "76a6415b-cb41-11d1-8b02-00600806d9b6", "IDispatch",
           "ConnectServer:9 get_Security_:1")
_interface("ISWbemServices", "76a6415c-cb41-11d1-8b02-00600806d9b6", "IDispatch",
           "Get:4 GetAsync:5 Delete:3 DeleteAsync:5 InstancesOf:4 InstancesOfAsync:5 SubclassesOf:4 "
           "SubclassesOfAsync:5 ExecQuery:5 ExecQueryAsync:6 AssociatorsOf:12 AssociatorsOfAsync:13 ReferencesTo:9 "
           "ReferencesToAsync:10 ExecNotificationQuery:5 ExecNotificationQueryAsync:6 ExecMethod:6 ExecMethodAsync:7 "
           "get_Security_:1")
_interface("ISWbemObjectSet", "76a6415f-cb41-11d1-8b02-00600806d9b6", "IDispatch",
           "get__NewEnum:1 Item:3 get_Count:1 get_Security_:1 ItemIndex:2")
_interface("ISWbemObject", "76a6415a-cb41-11d1-8b02-00600806d9b6", "IDispatch",
           "Put_:3 PutAsync_:4 Delete_:2 DeleteAsync_:4 Instances_:3 InstancesAsync_:4 Subclasses_:3 "
           "SubclassesAsync_:4 Associators_:11 AssociatorsAsync_:12 References_:8 ReferencesAsync_:9 ExecMethod_:5 "
           "ExecMethodAsync_:6 Clone_:1 GetObjectText_:2 SpawnDerivedClass_:2 SpawnInstance_:2 CompareTo_:3 "
           "get_Qualifiers_:1 get_Properties_:1 get_Methods_:1 get_Derivation_:1 get_Path_:1 get_Security_:1")
_interface('IWshShell', 'f935dc21-1cf0-11d0-adb9-00c04fd58a0b', 'IDispatch',
           'get_SpecialFolders:1 get_Environment:2 Run:4 Popup:5 CreateShortcut:2 ExpandEnvironmentStrings:2 '
           'RegRead:2 RegWrite:3 RegDelete:1')
_interface('IWshShell2', '24be5a30-edfe-11d2-b933-00104b365c9f', 'IWshShell',
           'LogEvent:4 AppActivate:3 SendKeys:2')
_interface('IWshShell3', '41904400-be18-11d3-a28b-00104bd35090', 'IWshShell2',
           'Exec:2 get_CurrentDirectory:1 put_CurrentDirectory:1')
_interface('IWshExec', '08fed190-be19-11d3-a28b-00104bd35090', 'IDispatch',
           'get_Status:1 get_StdIn:1 get_StdOut:1 get_StdErr:1 get_ProcessID:1 get_ExitCode:1 Terminate:0')
_interface('IWshShortcut', 'f935dc23-1cf0-11d0-adb9-00c04fd58a0b', 'IDispatch',
           'get_FullName:1 get_Arguments:1 put_Arguments:1 get_Description:1 put_Description:1 get_Hotkey:1 put_Hotkey:1 '
           'get_IconLocation:1 put_IconLocation:1 put_RelativePath:1 get_TargetPath:1 put_TargetPath:1 '
           'get_WindowStyle:1 put_WindowStyle:1 get_WorkingDirectory:1 put_WorkingDirectory:1 Load:1 Save:0')
_interface('ICMLuaUtil', '6edd6d74-c007-4e75-b76a-e5740995e24c', 'IUnknown',
           'SetRasCredentials:5 SetRasEntryProperties:6 DeleteRasEntry:2 LaunchInfSection:2 LaunchInfSectionEx:3 '
           'CreateLayerDirectory:1 ShellExec:5 SetRegistryStringValue:4 DeleteRegistryStringValue:3')
_interface('ISequentialStream', '0c733a30-2a1c-11ce-ade5-00aa0044773d', 'IUnknown', 'Read:3 Write:3')
_interface('IStream', '0000000c-0000-0000-c000-000000000046', 'ISequentialStream',
           'Seek:3::0 SetSize:1::0 CopyTo:4::1 Commit:1 Revert:0 LockRegion:3::01 UnlockRegion:3::01 Stat:2 Clone:1')
_interface('IPicture', '7bf80980-bf32-101a-8bbb-00aa00300cab', 'IUnknown',
           'get_Handle:1 get_hPal:1 get_Type:1 get_Width:1 get_Height:1 Render:10 set_hPal:1 get_CurDC:1 SelectPicture:3 '
           'get_KeepOriginalFormat:1 put_KeepOriginalFormat:1 PictureChanged:0 SaveAsFile:3 get_Attributes:1')
# What a program needs to run a .NET assembly in its own process.
_OBJECT = 'GetTypeInfoCount:1 GetTypeInfo:3 GetIDsOfNames:5 Invoke:8 get_ToString:1 Equals:2:0 GetHashCode:1 GetType:1 '
_MEMBER = 'get_MemberType:1 get_name:1 get_DeclaringType:1 get_ReflectedType:1 GetCustomAttributes:3 GetCustomAttributes_2:2 IsDefined:3 '
_interface('ICLRMetaHost', 'd332db9e-b9b3-4125-8207-a14884f53216', 'IUnknown',
           'GetRuntime:3 GetVersionFromFile:3 EnumerateInstalledRuntimes:1 EnumerateLoadedRuntimes:2 '
           'RequestRuntimeLoadedNotification:1 QueryLegacyV2RuntimeBinding:2 ExitProcess:1')
_interface('ICLRRuntimeInfo', 'bd39d1d2-ba2f-486a-89b0-b4b0cb466891', 'IUnknown',
           'GetVersionString:2 GetRuntimeDirectory:2 IsLoaded:2 LoadErrorString:4 LoadLibrary:2 GetProcAddress:2 GetInterface:3 '
           'IsLoadable:1 SetDefaultStartupFlags:2 GetDefaultStartupFlags:3 BindAsLegacyV2Runtime:0 IsStarted:2')
_interface('ICorRuntimeHost', 'cb2f6722-ab3a-11d2-9c40-00c04fa30a3e', 'IUnknown',
           'CreateLogicalThreadState:0 DeleteLogicalThreadState:0 SwitchInLogicalThreadState:1 SwitchOutLogicalThreadState:1 '
           'LocksHeldByLogicalThread:1 MapFile:2 GetConfiguration:1 Start:0 Stop:0 CreateDomain:3 GetDefaultDomain:1 EnumDomains:1 '
           'NextDomain:2 CloseEnum:1 CreateDomainEx:4 CreateDomainSetup:1 CreateEvidence:1 UnloadDomain:1 CurrentDomain:1')
_interface('ICLRRuntimeHost', '90f1a06c-7712-4762-86b5-7a5eba6bdb02', 'IUnknown',
           'Start:0 Stop:0 SetHostControl:1 GetCLRControl:1 UnloadAppDomain:2 ExecuteInAppDomain:3 GetCurrentAppDomainId:1 '
           'ExecuteApplication:6 ExecuteInDefaultAppDomain:5')
_interface('_AppDomain', '05f696dc-2b29-3663-ad8b-c4389cf2a713', 'IUnknown', _OBJECT + 'InitializeLifetimeService:1 '
           'GetLifetimeService:1 get_Evidence:1 add_DomainUnload:1 remove_DomainUnload:1 add_AssemblyLoad:1 remove_AssemblyLoad:1 '
           'add_ProcessExit:1 remove_ProcessExit:1 add_TypeResolve:1 remove_TypeResolve:1 add_ResourceResolve:1 '
           'remove_ResourceResolve:1 add_AssemblyResolve:1 remove_AssemblyResolve:1 add_UnhandledException:1 '
           'remove_UnhandledException:1 DefineDynamicAssembly:3 DefineDynamicAssembly_2:4 DefineDynamicAssembly_3:4 '
           'DefineDynamicAssembly_4:6 DefineDynamicAssembly_5:5 DefineDynamicAssembly_6:7 DefineDynamicAssembly_7:7 '
           'DefineDynamicAssembly_8:8 DefineDynamicAssembly_9:9 CreateInstance:3 CreateInstanceFrom:3 CreateInstance_2:4 '
           'CreateInstanceFrom_2:4 CreateInstance_3:10 CreateInstanceFrom_3:10 Load:2 Load_2:2 Load_3:2 Load_4:3 Load_5:4 Load_6:3 '
           'Load_7:3 ExecuteAssembly:3 ExecuteAssembly_2:2 ExecuteAssembly_3:4 get_FriendlyName:1 get_BaseDirectory:1')
_interface('_Assembly', '17156360-2f1a-384a-bc52-fde93c215c5b', 'IUnknown', _OBJECT + 'get_CodeBase:1 get_EscapedCodeBase:1 '
           'GetName:1 GetName_2:2 get_FullName:1 get_EntryPoint:1 GetType_2:2 GetType_3:3 GetExportedTypes:1 GetTypes:1')
_interface('_Type', 'bca8b44d-aad6-3a86-8ab7-03349f4f2da2', 'IUnknown', _OBJECT + _MEMBER + 'get_Guid:1 get_Module:1 '
           'get_Assembly:1 get_TypeHandle:1 get_FullName:1 get_Namespace:1 get_AssemblyQualifiedName:1 GetArrayRank:1 get_BaseType:1 '
           'GetConstructors:2 GetInterface:3 GetInterfaces:1 FindInterfaces:3:1 GetEvent:3 GetEvents:1 GetEvents_2:2 '
           'GetNestedTypes:2 GetNestedType:3 GetMember:4 GetDefaultMembers:1 FindMembers:5:3 GetElementType:1 IsSubclassOf:2 '
           'IsInstanceOfType:2:0 IsAssignableFrom:2 GetInterfaceMap:2 GetMethod:6 GetMethod_2:3 GetMethods:2 GetField:3 GetFields:2 '
           'GetProperty:3 GetProperty_2:7 GetProperties:2 GetMember_2:3 GetMembers:2 InvokeMember:9:3 get_UnderlyingSystemType:1 '
           'InvokeMember_2:7:3 InvokeMember_3:6:3 GetConstructor:6 GetConstructor_2:5 GetConstructor_3:2 GetConstructors_2:1 '
           'get_TypeInitializer:1 GetMethod_3:7 GetMethod_4:4 GetMethod_5:3 GetMethod_6:2')
_interface('_MethodInfo', 'ffcc1b5d-ecb8-38dd-9b01-3dc8abc2aa5f', 'IUnknown', _OBJECT + _MEMBER + 'GetParameters:1 '
           'GetMethodImplementationFlags:1 get_MethodHandle:1 get_Attributes:1 get_CallingConvention:1 Invoke_2:6:0 get_IsPublic:1 '
           'get_IsPrivate:1 get_IsFamily:1 get_IsAssembly:1 get_IsFamilyAndAssembly:1 get_IsFamilyOrAssembly:1 get_IsStatic:1 '
           'get_IsFinal:1 get_IsVirtual:1 get_IsHideBySig:1 get_IsAbstract:1 get_IsSpecialName:1 get_IsConstructor:1 Invoke_3:3:0')

IIDS = {item.iid: name for name, item in INTERFACES.items() if item.iid}
CLASSES, PROGIDS = {}, {}


def _class(guid, interfaces, *progids):
    clsid = uuid.UUID(guid).bytes_le
    CLASSES[clsid] = tuple(interfaces.split())
    PROGIDS.update((name.casefold(), clsid) for name in progids)
    return clsid


_class('4590f811-1d3a-11d0-891f-00aa004b2e24', 'IWbemLocator', 'WbemScripting.WbemLocator')
_class('674b6698-ee92-11d0-ad71-00c04fd8fdff', 'IWbemContext', 'WbemScripting.WbemContext')
_class('76a64158-cb41-11d1-8b02-00600806d9b6', 'ISWbemLocator', 'WbemScripting.SWbemLocator')
_class('0f87369f-a4e5-4cfc-bd3e-73e6154572dd', 'ITaskService', 'Schedule.Service', 'Schedule.Service.1')
SHELL_LINK = _class('00021401-0000-0000-c000-000000000046', 'IShellLinkW IShellLinkA IPersistFile')
_class('72c24dd5-d70a-438b-8a42-98424b88afb8', 'IWshShell3', 'WScript.Shell', 'WScript.Shell.1')
_class('13709620-c279-11ce-a49e-444553540000', 'IShellDispatch2', 'Shell.Application', 'Shell.Application.1')
_class('4991d34b-80a1-4291-83b6-3328366b9097', 'IBackgroundCopyManager', 'Microsoft.BackgroundCopyManager')
_class('f5078f35-c551-11d3-89b9-0000f81fe221', 'IXMLHTTPRequest', 'Msxml2.XMLHTTP', 'Msxml2.XMLHTTP.3.0')
_class('88d96a0a-f192-11d4-a65f-0040963251e5', 'IXMLHTTPRequest', 'Msxml2.XMLHTTP.6.0')
_class('ed8c108e-4349-11d2-91a4-00c04f7969e8', 'IXMLHTTPRequest', 'Microsoft.XMLHTTP')
META_HOST = uuid.UUID('9280188d-0e8e-4867-b30c-7fa83884e8de').bytes_le
RUNTIME_HOSTS = {uuid.UUID('cb2f6723-ab3a-11d2-9c40-00c04fa30a3e').bytes_le: 'ICorRuntimeHost',
                 uuid.UUID('90f1a06e-7712-4762-86b5-7a5eba6bdb02').bytes_le: 'ICLRRuntimeHost'}
CLR_VERSION = 'v4.0.30319'
CMLUA = _class('3e5fc7f9-9a51-4367-9063-a120244fbec7', 'ICMLuaUtil')

# Slots are shared by objects. The interface pointer is the object's identity at the guest boundary.
TRAMPOLINES = {name: i * 16 for i, name in enumerate(METHODS)}
TRAMPOLINE_SIZE = (len(TRAMPOLINES) * 16 + 4095) & -4096


@dataclass
class ComObject:
    interfaces: tuple
    state: dict
    pointers: dict
    refs: int = 1


class WindowsCOM:
    def _init_com(self):
        self.com_objects, self.com_tables, self.com_apartments, self.com_arrays = {}, {}, {}, {}
        self.com_traps = {}
        self.com_tasks, self.com_jobs = {}, {}
        self.com_folders = {'\\': '\\'}
        self.com_wmi_checks = set()
        self.com_created = self.com_job_number = 0
        self.com_security = False
        self.com_scratch = 0

    def _com_view(self, obj, interface):
        pointer = obj.pointers.get(interface)
        if pointer is None:
            if interface not in self.com_tables:
                table = self._place(len(INTERFACES[interface].methods) * self.PTR)
                if not table:
                    return 0
                slots = (f'{interface}::{method.name}' for method in INTERFACES[interface].methods)
                self._wp(table, *(self._com_trampoline(name) for name in slots))
                self.com_tables[interface] = table
            pointer = self._place(self.PTR)
            if not pointer:
                return 0
            self._wp(pointer, self.com_tables[interface])
            obj.pointers[interface] = pointer
            self.com_objects[pointer] = obj
        return pointer

    def _com_interface(self, obj, interface):
        if interface in obj.interfaces:
            return interface
        return next((item for item in obj.interfaces if interface in INTERFACES[item].bases), None)

    def _com_new(self, interfaces, state, requested, out):
        if not out:
            return E_POINTER
        self._wp(out, 0)
        obj = ComObject(interfaces, state, {})
        view = self._com_interface(obj, requested)
        if view is None:
            return E_NOINTERFACE
        if self.com_created >= MAX_OBJECTS:
            return E_OUTOFMEMORY
        pointer = self._com_view(obj, view)
        if not pointer:
            return E_OUTOFMEMORY
        self.com_created += 1
        self._wp(out, pointer)
        return 0

    def _com_out(self, interface, state, out):
        return self._com_new((interface,), state, interface, out)

    def _com_release(self, obj):
        obj.refs -= 1
        if not obj.refs:
            for pointer in obj.pointers.values():
                self.com_objects.pop(pointer, None)
        return obj.refs

    def _com_missing(self, name):
        counts = self.unmodeled if self.PTR == 4 else self.unimplemented
        if name in counts or len(counts) < 256:
            counts[name] = counts.get(name, 0) + 1
        return E_NOTIMPL

    def _com_call(self, name, args):
        try:
            return self._com_call_checked(name, args)
        except self.uc.UcError as error:
            return E_OUTOFMEMORY if error.errno == self.uc.UC_ERR_NOMEM else E_POINTER

    def _com_call_checked(self, name, args):
        obj = self.com_objects.get(args[0])
        if obj is None:
            return E_POINTER
        interface, method = name.split('::')
        if self._com_interface(obj, interface) is None:
            return E_NOINTERFACE
        a = self._com_args(METHODS[name], args[1:])
        if method == 'QueryInterface':
            iid, out = a
            if not out:
                return E_POINTER
            self._wp(out, 0)
            view = self._com_interface(obj, self._com_iid(iid))
            if view is None:
                return E_NOINTERFACE
            pointer = self._com_view(obj, view)
            if not pointer:
                return E_OUTOFMEMORY
            obj.refs += 1
            self._wp(out, pointer)
            return 0
        if method == 'AddRef':
            obj.refs += 1
            return obj.refs
        if method == 'Release':
            return self._com_release(obj)
        if method == 'GetTypeInfoCount':
            if not a[0]:
                return E_POINTER
            self._w32(a[0], 0)
            return 0
        if method == 'GetTypeInfo':
            return DISP_E_BADINDEX
        if method == 'GetIDsOfNames':
            return self._com_names(interface, obj.state, a)
        if method == 'Invoke':
            return self._com_invoke(interface, obj.state, a)
        return self._com_method(interface, method, obj.state, a)

    def _com_method(self, interface, method, state, a):
        if interface == 'IClassFactory':
            if method == 'CreateInstance':
                return self._com_activate(state['clsid'], a[0], self._com_iid(a[1]), a[2])
            if method == 'LockServer':
                return 0
        model = COM_MODELS.get(interface)
        if model:
            result = getattr(self, model)(interface, method, state, a)
            if result is not None:
                return result
        return self._com_missing(f'{interface}::{method}')

    def _com_names(self, interface, state, a):
        iid, names, count, _, out = a
        count &= DWORD
        if self._bytes(iid, 16) != NULL_GUID:
            return DISP_E_UNKNOWNINTERFACE
        if not names or not out or not 0 < count <= MAX_ITEMS:
            return E_INVALIDARG
        entries = _dispatch_entries(interface, state)
        name = self._text(self._rp(names), True, 256).casefold()
        self._w32(out, entries.get(name, DWORD), *([DWORD] * (count - 1)))
        return 0 if name in entries and count == 1 else DISP_E_UNKNOWNNAME

    def _com_invoke(self, interface, state, a):
        dispid, iid, _, flags, params, result, _, argument_error = a
        if self._bytes(iid, 16) != NULL_GUID:
            return DISP_E_UNKNOWNINTERFACE
        if not flags & 0xf:
            return DISP_E_MEMBERNOTFOUND
        name = next((key for key, value in _dispatch_entries(interface, state).items() if value == dispid & DWORD), None)
        if name is None:
            return DISP_E_MEMBERNOTFOUND
        if result:
            self.api_VariantInit((result,))
        count, named = (0, 0) if not params else struct.unpack('<II', self._bytes(params + 2 * self.PTR, 8))
        arguments = self._rp(params) if count else 0
        if count > 12 or named > 1 or (count and not arguments):
            return DISP_E_BADPARAMCOUNT
        writing = bool(flags & 12)
        if named and (not writing or self._u32(self._rp(params + self.PTR)) != DWORD - 2):
            return DISP_E_PARAMNOTFOUND
        if interface == 'ISWbemObject' and name in state['values']:
            if writing or count:
                return DISP_E_MEMBERNOTFOUND
            return self._wmi_write(result, *state['values'][name]) if result else 0
        method = next((slot for slot in INTERFACES[interface].methods[7:]
                       if _dispatch_name(slot) == name and (slot.name.startswith('put_') if writing else not slot.name.startswith('put_'))), None)
        if method is None:
            return DISP_E_MEMBERNOTFOUND
        if method.name.startswith('get_') and not flags & 3:
            return DISP_E_MEMBERNOTFOUND
        output, layout = _dispatch_signature(interface, method.name)
        if layout is None:
            return self._com_missing(f'{interface}::{method.name}')
        required = len(layout.rstrip('vpsni'))  # Lowercase letters designate optional parameters.
        if count < required or count > len(layout):
            return DISP_E_BADPARAMCOUNT
        if not self.com_scratch:
            self.com_scratch = self._place(16 * self._variant_size)
        if not self.com_scratch:
            return E_OUTOFMEMORY
        scratch = self.com_scratch
        converted = []
        for index, expected in enumerate(layout):
            value = self._com_variant(arguments + (count - 1 - index) * self._variant_size, True) if index < count else (VT_EMPTY, 0)
            kind, raw = value
            if expected in 'Vv':
                converted.append(value)
            elif expected in 'Pp':
                address = scratch + (index + 1) * self._variant_size
                self._com_write_variant(address, *value)
                converted.append(address)
            elif expected in 'Ss' and kind == VT_BSTR or expected in 'Nn' and kind in INTEGER_TYPES:
                converted.append(raw)
            elif expected in 'Ii' and kind in (VT_DISPATCH, VT_UNKNOWN):
                converted.append(raw)
            elif expected.islower() and kind in (VT_EMPTY, VT_NULL, VT_ERROR):
                converted.append(0)
            else:
                if argument_error:
                    self._w32(argument_error, count - 1 - index)
                return DISP_E_TYPEMISMATCH
        if output:
            self.api_VariantInit((scratch,))
            converted.append(scratch)
        status = self._com_method(interface, method.name, state, converted)
        if output and status < 0x80000000:
            if output == VT_VARIANT:
                if result:
                    self.mu.mem_write(result, self._bytes(scratch, self._variant_size))
                else:
                    self.api_VariantClear((scratch,))
            else:
                value = self._rp(scratch) if output in (VT_BSTR, VT_DISPATCH, VT_UNKNOWN) else self._u32(scratch)
                if result:
                    self._com_write_variant(result, output, value)
                elif output in (VT_DISPATCH, VT_UNKNOWN) and value in self.com_objects:
                    self._com_release(self.com_objects[value])
        return status

    def _com_args(self, method, args):
        converted = []
        offset = 0
        for index in range(method.count):
            value, slots = args[offset], 1
            if index in method.variants:
                if self.PTR == 4:
                    value = self._com_variant_bytes(struct.pack('<4I', *args[offset:offset + 4]))
                    slots = 4
                else:
                    value = self._com_variant(value)
            elif index in method.wide and self.PTR == 4:
                value |= args[offset + 1] << 32
                slots = 2
            converted.append(value)
            offset += slots
        return converted

    def _com_iid(self, address):
        return IIDS.get(self._bytes(address, 16))

    def _com_guid(self, address):
        if address:
            text = self._text(address, True, 64)
            if re.fullmatch(r'\{[0-9a-fA-F-]{36}\}', text):
                try:
                    return uuid.UUID(text).bytes_le
                except ValueError:
                    pass
        return None

    def api_CoInitializeEx(self, a):
        if a[0] or (a[1] & DWORD & ~0xe):
            return E_INVALIDARG
        mode = a[1] & 2
        teb = self._teb()
        current, refs = self.com_apartments.get(teb, (mode, 0))
        if current != mode:
            return 0x80010106  # RPC_E_CHANGED_MODE
        self.com_apartments[teb] = mode, refs + 1
        return S_FALSE if refs else 0

    def api_CoInitialize(self, a):
        return self.api_CoInitializeEx((a[0], 2))

    api_OleInitialize = api_CoInitialize

    def api_CoUninitialize(self, a):
        teb = self._teb()
        mode, refs = self.com_apartments.get(teb, (0, 0))
        if refs <= 1:
            self.com_apartments.pop(teb, None)
        else:
            self.com_apartments[teb] = mode, refs - 1
        return 0

    api_OleUninitialize = api_CoUninitialize

    def _com_ready(self):
        """A thread without an apartment of its own is in the multithreaded one, once any thread has made that."""
        return self._teb() in self.com_apartments or any(mode == 0 for mode, _ in self.com_apartments.values())

    def api_CoInitializeSecurity(self, a):
        if self.com_security:
            return 0x80010119  # RPC_E_TOO_LATE
        self.com_security = True
        return 0

    def api_CoSetProxyBlanket(self, a):
        return 0 if a[0] in self.com_objects else E_INVALIDARG

    def api_CLSIDFromProgID(self, a):
        if not a[1]:
            return E_POINTER
        guid = PROGIDS.get(self._text(a[0], True, 192).casefold()) if a[0] else None
        self.mu.mem_write(a[1], guid or NULL_GUID)
        return 0 if guid else 0x800401F3  # CO_E_CLASSSTRING

    api_CLSIDFromProgIDEx = api_CLSIDFromProgID

    def api_CLSIDFromString(self, a):
        if not a[1]:
            return E_POINTER
        if not a[0]:
            self.mu.mem_write(a[1], NULL_GUID)
            return 0
        guid = self._com_guid(a[0])
        if guid is None:
            return self.api_CLSIDFromProgID(a)
        self.mu.mem_write(a[1], guid)
        return 0

    def api_IIDFromString(self, a):
        guid = self._com_guid(a[0]) if a[0] else NULL_GUID
        if not a[1]:
            return E_POINTER
        if guid is None:
            return 0x800401F3
        self.mu.mem_write(a[1], guid)
        return 0

    def api_StringFromGUID2(self, a):
        if not a[0] or not a[1] or a[2] & DWORD < 39:
            return 0
        self._store_text(a[1], '{' + str(uuid.UUID(bytes_le=self._bytes(a[0], 16))).upper() + '}', True)
        return 39

    def api_StringFromCLSID(self, a):
        if not a[0] or not a[1]:
            return E_POINTER
        place = self._place(78)
        self._wp(a[1], place)
        if not place:
            return E_OUTOFMEMORY
        self.api_StringFromGUID2((a[0], place, 39))
        return 0

    api_StringFromIID = api_StringFromCLSID

    def _com_activate(self, clsid, outer, iid, out, factory=False):
        if not out:
            return E_POINTER
        self._wp(out, 0)
        if outer:
            return CLASS_E_NOAGGREGATION
        if clsid not in CLASSES:
            return REGDB_E_CLASSNOTREG
        if not self._com_ready():
            return 0x800401F0  # CO_E_NOTINITIALIZED
        interfaces = ('IClassFactory',) if factory else CLASSES[clsid]
        return self._com_new(interfaces, {'clsid': clsid}, iid, out)

    def api_CoCreateInstance(self, a):
        return self._com_activate(self._bytes(a[0], 16), a[1], self._com_iid(a[3]), a[4])

    def _com_server_local(self, pointer):
        host = self._rp(pointer + self.PTR) if pointer else 0
        return not host or self._text(host, True, 256).strip('\\').casefold() in ('', '.', 'localhost', pc.HOST.casefold())

    def api_CoGetClassObject(self, a):
        if not self._com_server_local(a[2]):
            if a[4]:
                self._wp(a[4], 0)
            return 0x800706BA
        return self._com_activate(self._bytes(a[0], 16), 0, self._com_iid(a[3]), a[4], factory=True)

    def api_CoCreateInstanceEx(self, a):
        count, entries = a[4] & DWORD, a[5]
        if not 0 < count <= MAX_ITEMS or not entries:
            return E_INVALIDARG
        clsid = self._bytes(a[0], 16)
        obj = None
        local = self._com_server_local(a[3])
        results = []
        for index in range(count):
            item = entries + index * 3 * self.PTR
            iid = self._com_iid(self._rp(item))
            self._wp(item + self.PTR, 0)
            if not local:
                result = 0x800706BA
            elif obj is None:
                result = self._com_activate(clsid, a[1], iid, item + self.PTR)
                if result == 0:
                    obj = self.com_objects[self._rp(item + self.PTR)]
            else:
                view = self._com_interface(obj, iid)
                pointer = self._com_view(obj, view) if view else 0
                result = 0 if pointer else E_OUTOFMEMORY if view else E_NOINTERFACE
                if pointer:
                    self._wp(item + self.PTR, pointer)
                    obj.refs += 1
            self._w32(item + 2 * self.PTR, result)
            results.append(result)
        if not obj:
            return results[0]
        return 0x00080012 if any(results) else 0  # CO_S_NOTALLINTERFACES

    def api_CoGetObject(self, a):
        if not a[3]:
            return E_POINTER
        self._wp(a[3], 0)
        moniker = self._text(a[0], True, 1024) if a[0] else ''
        iid = self._com_iid(a[2])
        if moniker.casefold().startswith('winmgmts:'):
            if not self._com_ready():
                return 0x800401F0
            path = re.sub(r'^\{[^}]*\}!?', '', moniker[9:])
            namespace, sep, class_path = path.partition(':')
            namespace = self._wmi_namespace(namespace)
            if namespace is None:
                return WBEM_E_INVALID_NAMESPACE
            if sep and class_path:
                result, state = self._wmi_object(namespace, class_path)
                return result or self._com_new(('ISWbemObject',), state, iid, a[3])
            return self._com_new(('ISWbemServices',), {'namespace': namespace}, iid, a[3])
        if moniker.casefold() in (
                'elevation:administrator!new:{' + str(uuid.UUID(bytes_le=CMLUA)) + '}',
                'elevation:highest!new:{' + str(uuid.UUID(bytes_le=CMLUA)) + '}'):
            return self._com_activate(CMLUA, 0, iid, a[3])
        return 0x800401E4  # MK_E_SYNTAX

    # Automation values. By-value VARIANTs are four words on x86 and passed indirectly on x64.

    @property
    def _variant_size(self):
        return 8 + 2 * self.PTR

    def _com_bstr(self, pointer, limit=MAX_TEXT):
        if not pointer:
            return ''
        size = min(self._u32(pointer - 4) & ~1, limit * 2)
        return self._bytes(pointer, size).decode('utf-16le', 'replace')

    def _com_string(self, text):
        return self._ole_string(text.encode('utf-16le', 'surrogatepass'))

    def _com_variant_bytes(self, raw):
        kind = struct.unpack_from('<H', raw)[0]
        fmt = NUMBER_FORMAT.get(kind, 'Q' if self.PTR == 8 else 'I')
        return kind, struct.unpack_from('<' + fmt, raw, 8)[0]

    def _com_variant(self, pointer, indirect=False):
        if not pointer:
            return VT_EMPTY, 0
        kind, value = self._com_variant_bytes(self._bytes(pointer, self._variant_size))
        if indirect and kind & VT_BYREF:
            kind ^= VT_BYREF
            if not value:
                return VT_EMPTY, 0
            if kind == VT_VARIANT:
                return self._com_variant(value)
            fmt = NUMBER_FORMAT.get(kind, 'Q' if self.PTR == 8 else 'I')
            value = struct.unpack('<' + fmt, self._bytes(value, struct.calcsize(fmt)))[0]
        return kind, value

    def _com_write_variant(self, pointer, kind, value=0):
        if not pointer:
            return
        fmt = NUMBER_FORMAT.get(kind, 'Q' if self.PTR == 8 else 'I')
        if kind == VT_BSTR and isinstance(value, str):
            value = self._com_string(value)
        if fmt in 'hiq':
            bits = struct.calcsize(fmt) * 8
            value = (value + (1 << (bits - 1))) % (1 << bits) - (1 << (bits - 1))
        if kind == VT_BOOL:
            value = -1 if value else 0
        raw = struct.pack('<H6x' + fmt, kind, value)
        self.mu.mem_write(pointer, raw.ljust(self._variant_size, b'\0'))

    def api_VariantClear(self, a):
        if not a[0]:
            return E_INVALIDARG
        kind, value = self._com_variant(a[0])
        if kind in (VT_UNKNOWN, VT_DISPATCH) and value in self.com_objects:
            self._com_release(self.com_objects[value])
        if kind & VT_ARRAY and not kind & VT_BYREF and value:
            result = self.api_SafeArrayDestroy((value,))
            if result:
                return result
        return self.api_VariantInit(a)

    def _variant_copy(self, a, indirect):
        if not all(a[:2]):
            return E_INVALIDARG
        if a[0] == a[1] and not indirect:
            return 0
        kind, value = self._com_variant(a[1], indirect)
        if kind == VT_BSTR and value:
            value = self._ole_string(self._bytes(value, min(self._u32(value - 4), MAX_TEXT * 2)))
            if not value:
                return E_OUTOFMEMORY
        elif kind in (VT_UNKNOWN, VT_DISPATCH) and value in self.com_objects:
            self.com_objects[value].refs += 1
        elif kind & VT_ARRAY and not kind & VT_BYREF and value:
            result, value = self._array_copy(value)
            if result:
                return result
        result = self.api_VariantClear(a)
        if not result:
            self._com_write_variant(a[0], kind, value)
        return result

    def api_VariantCopy(self, a):
        return self._variant_copy(a, False)

    def api_VariantCopyInd(self, a):
        return self._variant_copy(a, True)

    def api_VariantChangeType(self, a):
        kind, value = self._com_variant(a[1], True)
        target = a[3] & 0xffff
        if kind == VT_BSTR:
            value = self._com_bstr(value)
        elif kind not in NUMBER_FORMAT and kind != VT_EMPTY:
            return DISP_E_TYPEMISMATCH
        try:
            if target == VT_BSTR:
                value = str(value) if kind != VT_EMPTY else ''
            elif target == VT_BOOL:
                value = value.casefold() == 'true' if isinstance(value, str) and value.casefold() in ('true', 'false') else bool(int(value))
            elif target in (4, 5, 7):
                value = float(value)
            elif target in NUMBER_FORMAT:
                value = round(value) if isinstance(value, float) else int(value)
                struct.pack('<' + NUMBER_FORMAT[target], value)
            else:
                return DISP_E_TYPEMISMATCH
            result = self.api_VariantClear(a)
            if not result:
                self._com_write_variant(a[0], target, value)
            return result
        except (ValueError, OverflowError, struct.error):
            return DISP_E_TYPEMISMATCH

    def api_VariantChangeTypeEx(self, a):
        return self.api_VariantChangeType((a[0], a[1], a[3], a[4]))

    def _array_make(self, kind, bounds):
        fmt = NUMBER_FORMAT.get(kind)
        size = (struct.calcsize(fmt) if fmt else self._variant_size if kind == VT_VARIANT else self.PTR
                if kind in (VT_BSTR, VT_DISPATCH, VT_UNKNOWN) else 0)
        count = 1
        for extent, _ in bounds:
            count *= extent
        limit = MAX_DISK if fmt else 65536  # Programs pass whole files as bytes.
        if not size or count * size > limit or any(extent > limit for extent, _ in bounds) or len(self.com_arrays) >= MAX_OBJECTS:
            return 0
        address = self._place((24 if self.PTR == 8 else 16) + len(bounds) * 8 + 8)
        data = self._heap(max(count * size, 1)) if address else 0
        if not data:
            return 0
        self.mu.mem_write(data, bytes(count * size))
        flags = 0x80 | {VT_BSTR: 0x100, VT_UNKNOWN: 0x200, VT_DISPATCH: 0x400, VT_VARIANT: 0x800}.get(kind, 0)
        self._w32(address + 4, kind)
        address += 8
        self.mu.mem_write(address, struct.pack('<HHII', len(bounds), flags, size, 0))
        self._wp(address + (16 if self.PTR == 8 else 12), data)
        at = address + (24 if self.PTR == 8 else 16)
        for extent, lower in reversed(bounds):
            self.mu.mem_write(at, struct.pack('<Ii', extent, lower))
            at += 8
        self.com_arrays[address] = kind, size, data, bounds, count
        return address

    def api_SafeArrayCreate(self, a):
        kind, dims = a[0] & 0xffff, a[1] & DWORD
        if not a[2] or not 0 < dims <= 8:
            return 0
        bounds = tuple(struct.iter_unpack('<Ii', self._bytes(a[2], dims * 8)))
        return self._array_make(kind, bounds)

    def api_SafeArrayCreateVector(self, a):
        lower = struct.unpack('<i', struct.pack('<I', a[1] & DWORD))[0]
        return self._array_make(a[0] & 0xffff, ((a[2] & DWORD, lower),))

    def api_SafeArrayDestroy(self, a):
        array = self.com_arrays.get(a[0])
        if array is None:
            return 0 if not a[0] else E_INVALIDARG
        if self._u32(a[0] + 8):
            return DISP_E_ARRAYISLOCKED
        kind, size, data, _, count = array
        if kind in (VT_UNKNOWN, VT_DISPATCH, VT_VARIANT):
            for offset in range(0, count * size, size):
                if kind == VT_VARIANT:
                    vt, value = self._com_variant(data + offset)
                    if vt in (VT_UNKNOWN, VT_DISPATCH) and value in self.com_objects:
                        self._com_release(self.com_objects[value])
                elif (obj := self.com_objects.get(self._rp(data + offset))) is not None:
                    self._com_release(obj)
        del self.com_arrays[a[0]]
        self._free_heap(data)
        return 0

    def api_SafeArrayGetDim(self, a):
        array = self.com_arrays.get(a[0])
        return len(array[3]) if array else 0

    def api_SafeArrayGetElemsize(self, a):
        array = self.com_arrays.get(a[0])
        return array[1] if array else 0

    def api_SafeArrayGetVartype(self, a):
        array = self.com_arrays.get(a[0])
        if not array or not a[1]:
            return E_INVALIDARG
        self.mu.mem_write(a[1], struct.pack('<H', array[0]))
        return 0

    def _array_bound(self, a, upper):
        array = self.com_arrays.get(a[0])
        index = a[1] & DWORD
        if not array or not a[2]:
            return E_INVALIDARG
        if not 0 < index <= len(array[3]):
            return DISP_E_BADINDEX
        count, lower = array[3][index - 1]
        self._w32(a[2], lower + (count - 1 if upper else 0))
        return 0

    def api_SafeArrayGetLBound(self, a):
        return self._array_bound(a, False)

    def api_SafeArrayGetUBound(self, a):
        return self._array_bound(a, True)

    def api_SafeArrayLock(self, a):
        if a[0] not in self.com_arrays:
            return E_INVALIDARG
        locks = self._u32(a[0] + 8)
        if locks >= 65535:
            return E_FAIL
        self._w32(a[0] + 8, locks + 1)
        return 0

    def api_SafeArrayUnlock(self, a):
        if a[0] not in self.com_arrays:
            return E_INVALIDARG
        locks = self._u32(a[0] + 8)
        if not locks:
            return E_FAIL
        self._w32(a[0] + 8, locks - 1)
        return 0

    api_SafeArrayUnaccessData = api_SafeArrayUnlock

    def api_SafeArrayAccessData(self, a):
        if not a[1]:
            return E_INVALIDARG
        result = self.api_SafeArrayLock(a)
        if not result:
            self._wp(a[1], self.com_arrays[a[0]][2])
        return result

    def _array_element(self, a, operation):
        array = self.com_arrays.get(a[0])
        if not array or not a[1] or (not a[2] and (operation != 'put' or array[0] not in (VT_BSTR, VT_UNKNOWN, VT_DISPATCH))):
            return E_INVALIDARG
        kind, size, data, bounds, _ = array
        indices = struct.unpack(f'<{len(bounds)}i', self._bytes(a[1], 4 * len(bounds)))
        offset, stride = 0, 1
        for index, (extent, lower) in zip(indices, bounds):
            if not lower <= index < lower + extent:
                return DISP_E_BADINDEX
            offset += (index - lower) * stride
            stride *= extent
        pointer = data + offset * size
        if operation == 'ptr':
            self._wp(a[2], pointer)
        else:
            return self._array_transfer(kind, size, pointer if operation == 'put' else a[2],
                                        a[2] if operation == 'put' else pointer, operation == 'put')
        return 0

    def _array_transfer(self, kind, size, out, source, put=False):
        if kind == VT_VARIANT:
            if self._com_variant(source)[0] & VT_ARRAY:
                return E_NOTIMPL
            if not put:
                self.api_VariantInit((out,))
            return self.api_VariantCopy((out, source))
        if kind in (VT_BSTR, VT_DISPATCH, VT_UNKNOWN):
            value = source if put else self._rp(source)
            if kind == VT_BSTR and value:
                value = self._ole_string(self._bytes(value, min(self._u32(value - 4), MAX_TEXT * 2)))
                if not value:
                    return E_OUTOFMEMORY
            elif value in self.com_objects:
                self.com_objects[value].refs += 1
            if put and kind != VT_BSTR and (old := self.com_objects.get(self._rp(out))) is not None:
                self._com_release(old)
            self._wp(out, value)
        else:
            self.mu.mem_write(out, self._bytes(source, size))
        return 0

    def api_SafeArrayGetElement(self, a):
        return self._array_element(a, 'get')

    def api_SafeArrayPutElement(self, a):
        return self._array_element(a, 'put')

    def api_SafeArrayPtrOfIndex(self, a):
        return self._array_element(a, 'ptr')

    def _array_copy(self, source):
        array = self.com_arrays.get(source)
        if array is None:
            return E_INVALIDARG, 0
        kind, size, data, bounds, count = array
        copy = self._array_make(kind, bounds)
        if not copy:
            return E_OUTOFMEMORY, 0
        dest = self.com_arrays[copy][2]
        if kind in (VT_BSTR, VT_UNKNOWN, VT_DISPATCH, VT_VARIANT):
            for offset in range(0, count * size, size):
                result = self._array_transfer(kind, size, dest + offset, data + offset)
                if result:
                    self.api_SafeArrayDestroy((copy,))
                    return result, 0
        else:
            self.mu.mem_write(dest, self._bytes(data, count * size))
        return 0, copy

    def api_SafeArrayCopy(self, a):
        if not a[1]:
            return E_INVALIDARG
        result, copy = self._array_copy(a[0])
        self._wp(a[1], copy)
        return result

    # WMI

    @staticmethod
    def _wmi_namespace(path):
        path = path.replace('/', '\\').strip()
        if path.startswith('\\\\'):
            host, _, path = path[2:].partition('\\')
            if host.casefold() not in ('.', 'localhost', pc.HOST.casefold()):
                return None
        return {'': 'cimv2', 'root\\cimv2': 'cimv2', 'root\\securitycenter2': 'securitycenter2',
                'root\\wmi': 'wmi'}.get(path.strip('\\').casefold())

    def _wmi_class(self, namespace, name):
        make = WMI_CLASSES.get((namespace, name.casefold()))
        if make is None:
            return None
        canonical, rows = make
        fields, records = {}, []
        for row in rows(self):
            record = {}
            for prop, value in row.items():
                cim, value = value if isinstance(value, tuple) else _wmi_type(value)
                fields[prop.casefold()] = cim
                record[prop.casefold()] = cim, value
            records.append(record)
        fields.update({'__class': 8, '__namespace': 8, '__server': 8})
        return canonical, fields, records

    def _wmi_result(self, namespace, name, selected=None, conditions=()):
        data = self._wmi_class(namespace, name)
        if data is None:
            return WBEM_E_INVALID_CLASS, []
        label = f'WMI: {data[0]}'
        if label not in self.com_wmi_checks and len(self.com_wmi_checks) < 32:
            self.com_wmi_checks.add(label)
            self._check(label)
        canonical, fields, records = data
        if (selected is not None and not set(selected) <= fields.keys()
                or any(token[0] not in fields for token in conditions if isinstance(token, tuple))):
            return WBEM_E_INVALID_QUERY, []
        rows = []
        for record in records:
            record.update(__class=(8, canonical), __namespace=(8, 'ROOT\\' + namespace.upper()), __server=(8, pc.HOST))
            if not _wql_matches(record, conditions):
                continue
            values = record if selected is None else {key: value for key, value in record.items()
                                                       if key in selected or key.startswith('__')}
            rows.append({'name': canonical, 'values': values})
        return 0, rows

    def _wmi_query(self, namespace, language, query):
        if language.casefold() != 'wql':
            return WBEM_E_INVALID_QUERY_TYPE, []
        try:
            name, selected, conditions = _wql(query)
        except ValueError:
            return WBEM_E_INVALID_QUERY, []
        return self._wmi_result(namespace, name, selected, conditions)

    def _wmi_object(self, namespace, path):
        match = re.fullmatch(r'(\w+)(?:\.(\w+)\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|(\d+)))?', path)
        if not match:
            return WBEM_E_INVALID_CLASS, {}
        name, key, *values = match.groups()
        data = self._wmi_class(namespace, name)
        if data is None:
            return WBEM_E_INVALID_CLASS, {}
        name, fields, records = data
        if key:
            value = next(item for item in values if item is not None)
            record = next((row for row in records if str(row.get(key.casefold(), (0, None))[1]).casefold() == value.casefold()), None)
            return (0, {'name': name, 'values': record}) if record is not None else (WBEM_E_NOT_FOUND, {})
        return 0, {'name': name, 'values': {key: (kind, None) for key, kind in fields.items()}}

    def _wmi_write(self, out, cim, value):
        if value is None:
            self._com_write_variant(out, VT_NULL)
            return 0
        kind = {8: VT_BSTR, 101: VT_BSTR, 102: VT_BSTR, 20: VT_BSTR, 21: VT_BSTR,
                11: VT_BOOL, 16: VT_I2, 17: VT_UI1, 18: VT_I4, 19: VT_I4}.get(cim & ~0x2000, cim & ~0x2000)
        if cim & 0x2000:
            array = self._array_make(kind, ((len(value), 0),))
            if not array:
                return E_OUTOFMEMORY
            _, size, base, _, _ = self.com_arrays[array]
            for i, element in enumerate(value):
                if kind == VT_BSTR:
                    self._wp(base + i * size, self._com_string(str(element)))
                else:
                    self.mu.mem_write(base + i * size, struct.pack('<' + NUMBER_FORMAT[kind], element))
            self._com_write_variant(out, VT_ARRAY | kind, array)
        else:
            self._com_write_variant(out, kind, str(value) if kind == VT_BSTR else value)
        return 0

    def _wmi_services(self, interface, method, state, a):
        namespace = state['namespace']
        automation = interface == 'ISWbemServices'
        if method in ('ExecQuery', 'CreateInstanceEnum', 'InstancesOf'):
            if method == 'ExecQuery':
                language = self._com_bstr(a[1] if automation else a[0]) or ('WQL' if automation else '')
                query = self._com_bstr(a[0] if automation else a[1], 4096)
                result, rows = self._wmi_query(namespace, language, query)
            else:
                result, rows = self._wmi_result(namespace, self._com_bstr(a[0], 256))
            if not a[-1]:
                return E_POINTER
            self._wp(a[-1], 0)
            return result or self._com_out('ISWbemObjectSet' if automation else 'IEnumWbemClassObject', {'rows': rows, 'at': 0}, a[-1])
        if method in ('GetObject', 'Get'):
            out = a[-1] if automation else a[3]
            if not out:
                return E_POINTER
            self._wp(out, 0)
            if not automation and a[4]:
                self._wp(a[4], 0)
            result, obj = self._wmi_object(namespace, self._com_bstr(a[0], 256))
            return result or self._com_out('ISWbemObject' if automation else 'IWbemClassObject', obj, out)
        if method == 'ExecMethod':
            source, out = a[2], a[5]
            if not automation:
                source = a[4]
                if a[6]:
                    self._wp(a[6], 0)
            if out:
                self._wp(out, 0)
            path, called = self._com_bstr(a[0], 256), self._com_bstr(a[1], 64)
            if path.casefold() != 'win32_process' or namespace != 'cimv2':
                return WBEM_E_INVALID_METHOD if self._wmi_class(namespace, path) else WBEM_E_INVALID_CLASS
            if called.casefold() != 'create':
                return WBEM_E_INVALID_METHOD
            signature = self.com_objects.get(source)
            values = signature.state.get('values', {}) if signature else {}
            command = values.get('commandline', (8, ''))[1] or ''
            cwd = values.get('currentdirectory', (8, ''))[1] or ''
            pid, error = self._com_start(command, cwd=cwd, how='Win32_Process.Create')
            if not out:
                return 0
            result = {'returnvalue': (19, {0: 0, 2: 9, 5: 2, 87: 21, 193: 8}.get(error, 8)), 'processid': (19, pid)}
            return self._com_out('ISWbemObject' if automation else 'IWbemClassObject', {'name': '__PARAMETERS', 'values': result}, out)
        return None

    def _wmi_class_object(self, method, state, a):
        values = state['values']
        if method == 'Get':
            key = self._text(a[0], True, 256).casefold() if a[0] else ''
            if key not in values:
                return WBEM_E_NOT_FOUND
            if not a[2]:
                return E_POINTER
            cim, value = values[key]
            if a[3]:
                self._w32(a[3], cim)
            if a[4]:
                self._w32(a[4], 0)
            return self._wmi_write(a[2], cim, value)
        if method == 'Put':
            key = self._text(a[0], True, 256).casefold() if a[0] else ''
            if key not in values:
                return WBEM_E_NOT_FOUND
            kind, value = self._com_variant(a[2], True)
            cim = values[key][0]
            if kind in (VT_NULL, VT_EMPTY):
                value = None
            elif kind == VT_BSTR:
                value = self._com_bstr(value, 4096)
            elif kind not in (VT_I4, VT_UI4, VT_BOOL, VT_UNKNOWN, VT_DISPATCH):
                return DISP_E_TYPEMISMATCH
            elif cim == 8:
                return 0x80041005  # WBEM_E_TYPE_MISMATCH
            values[key] = cim, value
            return 0
        if method in ('Clone', 'SpawnInstance', 'Clone_', 'SpawnInstance_'):
            interface = 'ISWbemObject' if method.endswith('_') else 'IWbemClassObject'
            return self._com_out(interface, {**state, 'values': values.copy()}, a[-1])
        if method == 'GetMethod':
            for out in a[2:]:
                if out:
                    self._wp(out, 0)
            if (state['name'].casefold() != 'win32_process' or not a[0]
                    or self._text(a[0], True, 64).casefold() != 'create'):
                return WBEM_E_NOT_FOUND
            signatures = ({'commandline': (8, None), 'currentdirectory': (8, None), 'processstartupinformation': (13, None)},
                          {'processid': (19, None), 'returnvalue': (19, None)})
            for out, signature in zip(a[2:], signatures):
                if out:
                    result = self._com_out('IWbemClassObject', {'name': '__PARAMETERS', 'values': signature}, out)
                    if result:
                        return result
            return 0
        return None

    def _wmi_enum(self, interface, method, state, a):
        rows, at = state['rows'], state['at']
        variant = interface == 'IEnumVARIANT'
        if method == 'Reset':
            state['at'] = 0
            return 0
        if method == 'Clone':
            return self._com_out(interface, state.copy(), a[0])
        if method == 'Skip':
            count = a[-1] & DWORD
            state['at'] = min(at + count, len(rows))
            return S_FALSE if at + count > len(rows) else 0
        if method != 'Next':
            return None
        count, out, fetched = a[-3:]
        count &= DWORD
        if not out or (not fetched and (not variant or count != 1)):
            return E_POINTER
        taken = rows[at:at + min(count, MAX_ITEMS)]
        if fetched:
            self._w32(fetched, 0)
        if variant and taken:
            pointer = self._place(self.PTR)
            if not pointer:
                return E_OUTOFMEMORY
        for i, row in enumerate(taken):
            if variant:
                result = self._com_out('ISWbemObject', row, pointer)
                if not result:
                    self._com_write_variant(out + i * self._variant_size, VT_DISPATCH, self._rp(pointer))
            else:
                result = self._com_out('IWbemClassObject', row, out + i * self.PTR)
            if result:
                return result
            state['at'] += 1
            if fetched:
                self._w32(fetched, i + 1)
        return 0 if len(taken) == count else S_FALSE

    def _com_wmi(self, interface, method, state, a):
        if interface in ('IWbemLocator', 'ISWbemLocator') and method == 'ConnectServer':
            automation = interface == 'ISWbemLocator'
            out = a[-1]
            if not out:
                return E_POINTER
            self._wp(out, 0)
            host = self._com_bstr(a[0], 256) if automation else ''
            path = self._com_bstr(a[int(automation)], 256)
            if host:
                path = '\\\\' + host + '\\' + (path or 'root\\cimv2')
            namespace = self._wmi_namespace(path)
            if namespace is None:
                return WBEM_E_INVALID_NAMESPACE
            return self._com_out('ISWbemServices' if automation else 'IWbemServices', {'namespace': namespace}, out)
        if interface in ('IWbemServices', 'ISWbemServices'):
            return self._wmi_services(interface, method, state, a)
        if interface in ('IWbemClassObject', 'ISWbemObject'):
            return self._wmi_class_object(method, state, a)
        if interface in ('IEnumWbemClassObject', 'IEnumVARIANT'):
            return self._wmi_enum(interface, method, state, a)
        if interface == 'ISWbemObjectSet':
            if method == 'get_Count':
                return self._com_scalar(a[0], len(state['rows']))
            if method == 'get__NewEnum':
                return self._com_out('IEnumVARIANT', {**state, 'at': 0}, a[0])
            if method == 'ItemIndex':
                index = a[0] & DWORD
                if index >= len(state['rows']):
                    return WBEM_E_NOT_FOUND
                return self._com_out('ISWbemObject', state['rows'][index], a[1])
        return None

    # Task Scheduler

    def _com_task_property(self, interface, method, state, a):
        operation, _, prop = method.partition('_')
        kind, default = _task_property(interface, prop)
        if kind is None or operation not in ('get', 'put'):
            return None
        if operation == 'get':
            value = state.get(prop, default)
            if kind == 's':
                return self._com_bstr_out(a[0], value)
            return self._com_scalar(a[0], -int(bool(value)) if kind == 'b' else value, 2 if kind == 'b' else 4)
        state[prop] = self._com_bstr(a[0]) if kind == 's' else bool(a[0] & 0xffff) if kind == 'b' else a[0] & DWORD
        return 0

    @staticmethod
    def _task_key(folder, name):
        full = ntpath.normpath(ntpath.join(folder, name))
        return full, ('task', full.lstrip('\\').casefold())

    def _task_commands(self, definition):
        xml = definition.get('XmlText')
        if xml:
            commands, enabled = _task_xml(xml)
            if enabled is None:
                return commands, enabled, False
            task = ElementTree.fromstring(xml)
            if task.tag.rpartition('}')[2] != 'Task':
                return (), None, False
            automatic = any(node.findtext('{*}Enabled', 'true').strip().casefold() not in ('false', '0')
                            for node in task.findall('./{*}Triggers/*'))
            return commands, enabled, automatic
        commands = []
        for action in definition.get('Actions', {}).get('items', ()):
            path = action.get('Path', '').strip().strip('"')
            if path:
                args = action.get('Arguments', '')
                commands.append((f'"{path}" {args}'.rstrip(), action.get('WorkingDirectory', '')))
        triggers = definition.get('Triggers', {}).get('items', ())
        return tuple(commands), definition.get('Settings', {}).get('Enabled', True), any(t.get('Enabled', True) for t in triggers)

    def _task_register(self, method, folder, a):
        path, definition_or_xml, flags, _, _, logon, _, out = a
        if not out:
            return E_POINTER
        self._wp(out, 0)
        name = self._com_bstr(path, 260)
        if not name or re.search(r'[\x00-\x1f"<>|/?*:]', name):
            return E_INVALIDARG
        full, key = self._task_key(folder, name)
        flags &= DWORD
        if flags & 1 and flags & 6 or not flags & 7 or logon & DWORD > 6:
            return E_INVALIDARG
        if method == 'RegisterTask':
            definition = {'XmlText': self._com_bstr(definition_or_xml)}
        else:
            obj = self.com_objects.get(definition_or_xml)
            if obj is None or 'ITaskDefinition' not in obj.interfaces:
                return E_INVALIDARG
            definition = obj.state
        commands, enabled, automatic = self._task_commands(definition)
        if enabled is None:
            return 0x8004131A  # SCHED_E_MALFORMEDXML
        if not commands:
            return 0x80041319  # SCHED_E_MISSINGNODE
        if flags & 1:
            return 0  # TASK_VALIDATE_ONLY
        exists = key in self.win32.registrations
        if exists and not flags & 4:
            return 0x800700B7
        if not exists and not flags & 2:
            return 0x80070002
        if self.com_created >= MAX_OBJECTS:
            return E_OUTOFMEMORY
        # A registration keeps a snapshot of the definition, even when the caller edits it later.
        state = {'path': full, 'key': key, 'definition': deepcopy(definition), 'automatic': automatic}
        enabled = enabled and not flags & 8
        actions = self.win32.registration_actions(key, 'update' if exists else 'create', commands, True, enabled=enabled)
        if key not in self.win32.registrations:
            return E_OUTOFMEMORY
        self.com_tasks[key] = state
        if automatic:
            self._note_registrations(actions)
        return self._com_out('IRegisteredTask', state, out)

    def _task_folder(self, method, folder, a):
        path, _ = self._task_key(folder, self._com_bstr(a[0], 260))
        key = path.casefold()
        if not path.startswith('\\') or path.startswith('\\\\'):
            return E_INVALIDARG
        exists = self.com_folders.get(key)
        if method == 'GetFolder' and exists is None:
            return 0x80070002
        if method == 'DeleteFolder':
            if exists is None:
                return 0x80070002
            if key == '\\':
                return E_ACCESSDENIED
            if any(value.startswith(key + '\\') for value in self.com_folders) or any(
                    kind == 'task' and name.startswith(key[1:] + '\\') for kind, name, *_ in self.win32.registrations):
                return 0x80070091  # ERROR_DIR_NOT_EMPTY
            del self.com_folders[key]
            return 0
        if method == 'CreateFolder':
            if exists is not None:
                return 0x800700B7
            if len(self.com_folders) >= MAX_ITEMS:
                return E_OUTOFMEMORY
            if ntpath.dirname(key) not in self.com_folders:
                return 0x80070003
            if a[1][0] not in (VT_EMPTY, VT_NULL, VT_ERROR):
                return self._com_missing('ITaskFolder::CreateFolder')
        path = exists or path
        result = self._com_out('ITaskFolder', {'Path': path, 'Name': ntpath.basename(path) or path}, a[-1])
        if not result and method == 'CreateFolder':
            self.com_folders[key] = path
        return result

    def _com_task(self, interface, method, state, a):
        if interface == 'ITaskService':
            if method == 'Connect':
                server = self._variant_text(a[0]).strip('\\')
                if server.casefold() not in ('', '.', 'localhost', pc.HOST.casefold()):
                    return 0x800706BA  # RPC_S_SERVER_UNAVAILABLE
                if any(self._variant_text(value) for value in a[1:]):
                    return E_ACCESSDENIED
                state['Connected'] = True
                return 0
            if method in ('GetFolder', 'NewTask'):
                if not state.get('Connected'):
                    return 0x80041315  # SCHED_E_SERVICE_NOT_RUNNING
                if method == 'NewTask':
                    return E_INVALIDARG if a[0] & DWORD else self._com_out('ITaskDefinition', {}, a[1])
                return self._task_folder('GetFolder', '\\', a)
        elif interface == 'ITaskFolder':
            folder = state['Path']
            if method in ('GetFolder', 'CreateFolder', 'DeleteFolder'):
                return self._task_folder(method, folder, a)
            if method in ('RegisterTask', 'RegisterTaskDefinition'):
                return self._task_register(method, folder, a)
            if method in ('GetTask', 'DeleteTask'):
                name = self._com_bstr(a[0], 260)
                path, key = self._task_key(folder, name)
                if key not in self.win32.registrations:
                    return 0x80070002
                if method == 'GetTask':
                    return self._com_out('IRegisteredTask', self.com_tasks.get(key, {'path': path, 'key': key}), a[1])
                self.win32.registration_actions(key, 'delete', None, True)
                self.com_tasks.pop(key, None)
                return 0
        elif interface == 'ITaskDefinition':
            prop = method.removeprefix('get_')
            nested = {'RegistrationInfo': 'IRegistrationInfo', 'Triggers': 'ITriggerCollection', 'Settings': 'ITaskSettings',
                      'Principal': 'IPrincipal', 'Actions': 'IActionCollection'}.get(prop)
            if method.startswith('get_') and nested:
                return self._com_out(nested, state.setdefault(prop, {}), a[0])
        elif interface in ('IActionCollection', 'ITriggerCollection'):
            items = state.setdefault('items', [])
            actions = interface == 'IActionCollection'
            if method == 'Create':
                value = a[0] & DWORD
                specific = ({0: 'IExecAction'} if actions else {1: 'ITimeTrigger', 8: 'IBootTrigger', 9: 'ILogonTrigger'}).get(value)
                if not specific:
                    return self._com_missing(f'{interface}::{method}')
                if len(items) >= MAX_ITEMS:
                    return E_OUTOFMEMORY
                item = {'Type': value, 'interface': specific}
                result = self._com_out(specific, item, a[1])
                if not result:
                    items.append(item)
                return result
            if method == 'get_Count':
                return self._com_scalar(a[0], len(items))
            if method in ('get_Item', 'Remove'):
                kind, index = a[0] if method == 'Remove' else (VT_I4, a[0] & DWORD)
                if kind not in (VT_I4, VT_UI4) or not 1 <= index <= len(items):
                    return E_INVALIDARG
                if method == 'get_Item':
                    return self._com_out(items[index - 1]['interface'], items[index - 1], a[1])
                items.pop(index - 1)
                return 0
            if method == 'Clear':
                items.clear()
                return 0
        elif interface == 'IRegisteredTask':
            key, path = state['key'], state['path']
            saved = self.win32.registrations.get(key)
            if method in ('get_Name', 'get_Path'):
                return self._com_bstr_out(a[0], ntpath.basename(path) if method == 'get_Name' else path)
            if not saved:
                return 0x80070002
            if method in ('Run', 'RunEx'):
                if not a[-1]:
                    return E_POINTER
                self._wp(a[-1], 0)
                if not saved[2]:
                    return 0x80041326  # SCHED_E_TASK_DISABLED
                if not state.get('definition', {}).get('Settings', {}).get('AllowDemandStart', True):
                    return 0x80041328  # SCHED_E_START_ON_DEMAND
                actions = self.win32.registration_actions(key, 'start', None, True)
                for command, run, _, _, folder in actions:
                    if run == 'started':
                        directory = self.win32.full_path(self._expand(folder)) if folder else pc.SYSTEM_DIR
                        command = self._expand(command)
                        file, resolved = self.win32.resolve_process(command, cwd=directory, fallback=self._system_process_file)
                        if file is None or self._com_start(resolved, file['path'], directory, how='IRegisteredTask::Run')[1]:
                            self.win32.note_unfollowed(command, directory)
                    else:
                        self.win32.note_started(command, cwd=folder, run=run, how='IRegisteredTask::Run')
                return self._com_out('IRunningTask', {'Path': path, 'Name': ntpath.basename(path)}, a[-1])
            if method == 'get_Enabled':
                return self._com_scalar(a[0], -int(bool(saved[2])), 2)
            if method == 'put_Enabled':
                actions = self.win32.registration_actions(key, 'update', None, True, enabled=bool(a[0] & 0xffff))
                if state.get('automatic', True):
                    self._note_registrations(actions)
                return 0
            if method == 'get_Definition' and 'definition' in state:
                return self._com_out('ITaskDefinition', deepcopy(state['definition']), a[0])
            if method == 'get_Xml' and 'XmlText' in state.get('definition', {}):
                return self._com_bstr_out(a[0], state['definition']['XmlText'])
            if method == 'get_State':
                return self._com_scalar(a[0], 3 if saved[2] else 1)  # READY or DISABLED
        return self._com_task_property(interface, method, state, a)

    def _com_scalar(self, out, value, size=4):
        if not out:
            return E_POINTER
        self.mu.mem_write(out, (value & ((1 << size * 8) - 1)).to_bytes(size, 'little'))
        return 0

    def _com_bstr_out(self, out, value):
        if not out:
            return E_POINTER
        pointer = self._com_string(value)
        self._wp(out, pointer)
        return 0 if pointer else E_OUTOFMEMORY

    def _variant_text(self, variant):
        return self._com_bstr(variant[1]) if variant[0] == VT_BSTR else ''

    def _com_start(self, command, application='', cwd='', *, how):
        if not command.strip():
            return 0, 87
        process, thread, child = self._start_child(command, application, False, cwd, how=how)
        if child is None:
            return 0, self.win32.last_error
        self.objects.pop(process, None)
        self.objects.pop(thread, None)
        return child.pid, 0

    # Shell automation and shortcut files

    def _shortcut_save(self, state, path, remember):
        if not path:
            return E_INVALIDARG
        data = _shortcut_data(state)
        if not data:
            return E_INVALIDARG
        previous = self.win32.disk.get(self.win32.full_path(path).casefold())
        size = len(previous['data']) if previous else 0
        if self.win32._disk_bytes() + max(0, len(data) - size) > MAX_DISK:
            return 0x80070070
        handle = self._open_path(path, 0x40000000, 2)
        if not handle:
            return _win_error(self.win32.last_error)
        file = self.win32.files[handle]
        result = self.win32.write(file, data)
        if result:
            self._publish_file_write(file['data'], 0, file['pos'])
            if remember:
                state['File'] = path
                state['Dirty'] = False
        self._close_file(handle)
        return 0 if result else _win_error(self.win32.last_error)

    def _shortcut_load(self, state, name):
        if not name:
            return E_INVALIDARG
        path = self.win32.full_path(name)
        item = self.win32.process_file(path)
        if item is None or self.win32.path_removed(path):
            return _win_error(2)
        self._sync_file(item['data'])
        link = shortcut_target(path, item['data'][:65537])
        if link is None:
            return E_FAIL
        state.update(zip(('Path', 'Arguments', 'WorkingDirectory'), link))
        state.update(File=path, Dirty=False)
        return 0

    def _com_shortcut(self, interface, method, state, a):
        if interface in ('IPersist', 'IPersistFile'):
            if method == 'GetClassID':
                if not a[0]:
                    return E_POINTER
                self.mu.mem_write(a[0], SHELL_LINK)
                return 0
            if method == 'Save':
                return self._shortcut_save(state, self._text(a[0], True, 4096) if a[0] else state.get('File'), bool(a[1]))
            if method == 'Load':
                name = self._text(a[0], True, 4096) if a[0] else ''
                return self._shortcut_load(state, name)
            if method == 'IsDirty':
                return 0 if state.get('Dirty') else S_FALSE
            if method == 'GetCurFile':
                if not a[0]:
                    return E_POINTER
                path = state.get('File', '*.lnk')
                pointer = self._place((len(path.encode('utf-16le', 'surrogatepass')) + 2))
                self._wp(a[0], pointer)
                if not pointer:
                    return E_OUTOFMEMORY
                self._store_text(pointer, path, True)
                return 0 if 'File' in state else S_FALSE
            if method == 'SaveCompleted':
                return 0
            return None
        if interface == 'IWshShortcut':
            if method == 'Save':
                return self._shortcut_save(state, state['File'], True)
            if method == 'Load':
                return self._shortcut_load(state, self._com_bstr(a[0], 4096))
            operation, _, prop = method.partition('_')
            translate = {'FullName': 'File', 'TargetPath': 'Path', 'WindowStyle': 'ShowCmd'}
        else:
            operation, prop = method[:3].lower(), method[3:]
            translate = {}
        prop = translate.get(prop, prop)
        if prop not in LINK_PROPERTIES or operation not in ('get', 'put', 'set'):
            return None
        numeric = prop in ('ShowCmd', 'Hotkey') and not (interface == 'IWshShortcut' and prop == 'Hotkey')
        default = 1 if prop == 'ShowCmd' else 0 if numeric else ''
        wide = interface != 'IShellLinkA'
        if operation == 'get':
            value = state.get(prop, default)
            if numeric:
                return self._com_scalar(a[0], value, 2 if prop == 'Hotkey' else 4)
            if interface == 'IWshShortcut':
                if prop == 'IconLocation' and value:
                    value += f", {state.get('IconIndex', 0)}"
                return self._com_bstr_out(a[0], value)
            room = a[1] & DWORD
            if not a[0] or not room:
                return E_INVALIDARG
            encoded = value.encode('utf-16le' if wide else 'cp1252', 'replace')
            unit = 2 if wide else 1
            self.mu.mem_write(a[0], encoded[:(room - 1) * unit] + bytes(unit))
            if prop == 'IconLocation' and a[2]:
                self._w32(a[2], state.get('IconIndex', 0))
            if prop == 'Path' and a[2]:
                self.mu.mem_write(a[2], bytes(592 if wide else 320))
            return 0 if value else S_FALSE
        if numeric:
            value = a[0] & DWORD
        else:
            value = self._com_bstr(a[0], 4096) if interface == 'IWshShortcut' else self._text(a[0], wide, 4096) if a[0] else ''
        if prop == 'IconLocation':
            if interface == 'IWshShortcut':
                location, sep, index = value.rpartition(',')
                if sep:
                    try:
                        state['IconIndex'] = int(index)
                        value = location.strip()
                    except ValueError:
                        return E_INVALIDARG
            else:
                state['IconIndex'] = a[1] & DWORD
        if prop == 'Hotkey' and not numeric:
            code = _shortcut_hotkey(value)
            if value and not code:
                return E_INVALIDARG
            state['HotkeyCode'] = code
        state[prop] = value
        state['Dirty'] = True
        return 0

    def _com_shell(self, interface, method, state, a):
        if method in ('ShellExecute', 'ShellExec'):
            if not a[0]:
                return E_INVALIDARG
            if method == 'ShellExecute':
                params, cwd, verb = (value if kind == VT_BSTR else 0 for kind, value in a[1:4])
                api, mask = 'Shell.Application.ShellExecute', 0
            else:
                params, cwd, verb = a[1], a[2], 0
                api, mask = 'ICMLuaUtil::ShellExec', a[3] & DWORD
            return 0 if self._shell_execute(a[0], params, cwd, True, verb=verb, api=api, mask=mask) else _win_error(self.win32.last_error)
        if interface == 'IWshExec':
            child = state['child']
            if method == 'get_ProcessID':
                return self._com_scalar(a[0], child.pid)
            if method == 'get_Status':
                return self._com_scalar(a[0], int(child.exit_code is not None))
            if method == 'Terminate':
                child.exit_code = 1
                return 0
            if method == 'get_ExitCode':
                return self._com_scalar(a[0], child.exit_code or 0)
            return None
        if method == 'CreateShortcut':
            path = self._com_bstr(a[0], 4096)
            if not path.casefold().endswith('.lnk'):
                return self._com_missing('IWshShell::CreateShortcut') if path.casefold().endswith('.url') else E_INVALIDARG
            return self._com_out('IWshShortcut', {'File': self.win32.full_path(path)}, a[1])
        if method == 'RegWrite':
            return self._com_reg_write((a[0], self._com_variant(a[1], True), self._com_variant(a[2], True)))
        if method == 'ExpandEnvironmentStrings':
            return self._com_bstr_out(a[1], self._expand(self._com_bstr(a[0])))
        if method == 'get_CurrentDirectory':
            return self._com_bstr_out(a[0], self.win32.cwd)
        if method == 'put_CurrentDirectory':
            if self.win32.handle('SetCurrentDirectoryW', (a[0],)):
                return 0
            return _win_error(self.win32.last_error)
        if method in ('Run', 'Exec'):
            out = a[-1]
            if not out:
                return E_POINTER
            if method == 'Run':
                self._w32(out, 0)
            else:
                self._wp(out, 0)
            command = self._expand(self._com_bstr(a[0], 4096))
            if method == 'Run':
                item, _ = self.win32.resolve_process(command)
                if item and item['path'].casefold().endswith(ASSOCIATED):
                    path = item['path']
                    args = next((args.strip() for target, args in process_candidates(command)
                                 if self.win32.full_path(target).casefold() == path.casefold()), '')
                    return (0 if self._shell_execute(self._com_string(path), self._com_string(args), 0, True, api='WScript.Shell.Run')
                            else _win_error(self.win32.last_error))
                _, error = self._com_start(command, how='WScript.Shell.Run')
                return _win_error(error)
            process, thread, child = self._start_child(command, '', False, how='WScript.Shell.Exec')
            if child is None:
                return _win_error(self.win32.last_error)
            self.objects.pop(process, None)
            self.objects.pop(thread, None)
            return self._com_out('IWshExec', {'child': child}, out)
        return None

    def _com_reg_write(self, a):
        target = self._com_bstr(a[0], 2048)
        root, _, path = target.partition('\\')
        root = {'HKLM': 0x80000002, 'HKEY_LOCAL_MACHINE': 0x80000002, 'HKCU': 0x80000001, 'HKEY_CURRENT_USER': 0x80000001,
                'HKCR': 0x80000000, 'HKEY_CLASSES_ROOT': 0x80000000, 'HKU': 0x80000003, 'HKEY_USERS': 0x80000003,
                'HKCC': 0x80000005, 'HKEY_CURRENT_CONFIG': 0x80000005}.get(root.upper())
        if root is None or not path:
            return E_INVALIDARG
        key, _, name = path.rpartition('\\')
        kind = self._variant_text(a[2]).upper() or 'REG_SZ'
        value = a[1]
        if kind in ('REG_SZ', 'REG_EXPAND_SZ'):
            if value[0] == VT_BSTR:
                data = (self._com_bstr(value[1]) + '\0').encode('utf-16le', 'surrogatepass')
            elif value[0] in NUMBER_FORMAT:
                data = (str(value[1]) + '\0').encode('utf-16le')
            else:
                return DISP_E_TYPEMISMATCH
            kind = 1 if kind == 'REG_SZ' else 2
        elif kind in ('REG_DWORD', 'REG_BINARY') and value[0] in (VT_I2, VT_I4, VT_UI4, VT_UI1):
            data = struct.pack('<I', value[1] & DWORD)
            kind = 4 if kind == 'REG_DWORD' else 3
        else:
            return E_INVALIDARG
        pointer = self._place(self.PTR)
        if not pointer:
            return E_OUTOFMEMORY
        result = self._open_key(root, key, pointer, True)
        if result:
            return _win_error(result)
        handle = self._rp(pointer)
        place = self._place(len(data))
        if not place:
            self.api_RegCloseKey((handle,))
            return E_OUTOFMEMORY
        self.mu.mem_write(place, data)
        result = self.api_RegSetValueEx((handle, self._com_string(name), 0, kind, place, len(data)), True)
        self.api_RegCloseKey((handle,))
        return _win_error(result)

    # Network APIs share the offline capture. XMLHTTP fails at send and BITS stays in transient error.

    def _com_network(self, interface, method, state, a):
        if interface == 'IXMLHTTPRequest':
            if method == 'open':
                url = self._com_bstr(a[1], 4096)
                if not _http_url(url) or not a[0]:
                    return E_INVALIDARG
                async_kind, async_value = a[2]
                state.update(url=url, method=self._com_bstr(a[0], 32), ready=1, sent=False,
                             asynchronous=async_kind == VT_BOOL and bool(async_value))
                return 0
            if method == 'send':
                if state.get('ready') != 1:
                    return 0x8000000A  # E_PENDING
                self.network.record(f'{interface}::send', url=state['url'], method=state['method'])
                state.update(ready=4, sent=True)
                return 0 if state['asynchronous'] else 0x80072EFD  # Cannot connect.
            if method == 'setRequestHeader':
                return 0 if state.get('ready') == 1 else E_FAIL
            if method == 'abort':
                state.clear()
                return 0
            if method == 'get_readyState':
                return self._com_scalar(a[0], state.get('ready', 0))
            if method in ('get_status', 'get_statusText', 'get_responseText', 'get_responseXML', 'get_responseBody',
                          'get_responseStream', 'getResponseHeader', 'getAllResponseHeaders'):
                return 0x80072EFD if state.get('sent') else 0x8000000A
            return None
        if interface == 'IBackgroundCopyManager':
            if method == 'CreateJob':
                if not a[2] or not a[3] or a[1] & DWORD > 2:
                    return E_INVALIDARG
                if len(self.com_jobs) >= MAX_ITEMS:
                    return E_OUTOFMEMORY
                self.com_job_number += 1
                guid = uuid.UUID(int=(8 << 76) | self.com_job_number).bytes_le
                job = {'guid': guid, 'files': [], 'type': a[1] & DWORD, 'state': 3}
                result = self._com_out('IBackgroundCopyJob', job, a[3])
                if not result:
                    self.mu.mem_write(a[2], guid)
                    self.com_jobs[guid] = job
                return result
            if method == 'GetJob':
                job = self.com_jobs.get(self._bytes(a[0], 16))
                return self._com_out('IBackgroundCopyJob', job, a[1]) if job is not None else 0x80200001
            return None
        if method == 'GetState':
            return self._com_scalar(a[0], state['state'])
        if method == 'GetId':
            if not a[0]:
                return E_POINTER
            self.mu.mem_write(a[0], state['guid'])
            return 0
        if method == 'GetType':
            return self._com_scalar(a[0], state['type'])
        if method == 'GetProgress':
            if not a[0]:
                return E_POINTER
            self.mu.mem_write(a[0], struct.pack('<QQII', (1 << 64) - 1, 0, len(state['files']), 0))
            return 0
        if method in ('AddFile', 'AddFileSet'):
            count = 1 if method == 'AddFile' else a[0] & DWORD
            if state['state'] == 8 or state['type'] != 0:
                return 0x80200002  # BG_E_INVALID_STATE
            if count > MAX_ITEMS - len(state['files']):
                return E_OUTOFMEMORY
            files = []
            for index in range(count):
                remote, local = a if method == 'AddFile' else (self._rp(a[1] + (index * 2 + i) * self.PTR) for i in range(2))
                if not remote or not local:
                    return E_INVALIDARG
                url, path = self._text(remote, True, 4096), self._text(local, True, 4096)
                if not _http_url(url) or not path:
                    return E_INVALIDARG
                files.append((url, path))
            state['files'].extend(files)
            return 0
        if method == 'Resume':
            if state['state'] == 8:
                return 0x80200002
            if not state['files']:
                return 0x80200003  # BG_E_EMPTY
            state['state'] = 5
            for url, path in state['files']:
                self.network.record(f'{interface}::Resume', url=url, method='GET', file=path)
            return 0
        if method == 'Suspend' and state['state'] != 8:
            state['state'] = 3
            return 0
        if method == 'Cancel':
            state['state'] = 8
            self.com_jobs.pop(state['guid'], None)
            return 0
        if method == 'Complete':
            return 0x80200002
        return None

    # The .NET runtime. It runs no assembly, but it takes each one that the program hands over.

    def api_CLRCreateInstance(self, a):
        if self._bytes(a[0], 16) != META_HOST:
            return REGDB_E_CLASSNOTREG
        return self._com_new(('ICLRMetaHost',), {}, self._com_iid(a[1]), a[2])

    def _runtime_host(self, clsid, iid, out):
        name = RUNTIME_HOSTS.get(self._bytes(clsid, 16))
        return self._com_new((name,), {}, self._com_iid(iid), out) if name else REGDB_E_CLASSNOTREG

    def api_CorBindToRuntimeEx(self, a):
        return self._runtime_host(*a[3:6])

    def _runtime_text(self, text, out, room):
        size = self._u32(room) if room else 0
        if room:
            self._w32(room, len(text) + 1)
        if size <= len(text):
            return 0x8007007A
        self._store_text(out, text, True)
        return 0

    def _assembly_file(self, name):
        path = self.win32.full_path(name)
        item = None if self.win32.path_removed(path) else self.win32.process_file(path)
        if item is None or item['data'] is None:
            return b''
        self._sync_file(item['data'])
        return bytes(item['data'])

    def _assembly_loaded(self, data, out):
        if data[:2] != b'MZ':
            self._wp(out, 0)
            return 0x8007000B if data else 0x80070002
        self.win32.note_script('hosted-assembly', data, True)
        return self._com_out('_Assembly', {'assembly': data}, out)

    def _assembly_started(self, state):
        self.win32.note_script('hosted-assembly', state['assembly'], False)

    def _com_runtime(self, interface, method, state, a):
        if method == 'GetRuntime':
            return self._com_new(('ICLRRuntimeInfo',), {}, self._com_iid(a[1]), a[2])
        if method in ('GetVersionString', 'GetRuntimeDirectory'):
            text = CLR_VERSION if method == 'GetVersionString' else f'C:\\Windows\\Microsoft.NET\\Framework64\\{CLR_VERSION}\\'
            return self._runtime_text(text if self.PTR == 8 else text.replace('Framework64', 'Framework'), a[0], a[1])
        if method == 'GetVersionFromFile':
            return self._runtime_text(CLR_VERSION, a[1], a[2])
        if method == 'GetInterface' and interface == 'ICLRRuntimeInfo':
            return self._runtime_host(*a)
        if method == 'IsLoadable':
            return self._com_scalar(a[0], 1)
        if method in ('IsLoaded', 'IsStarted'):
            for out in a[int(method == 'IsLoaded'):]:
                self._com_scalar(out, 0)
            return 0
        if method in ('Start', 'Stop', 'SetDefaultStartupFlags', 'BindAsLegacyV2Runtime', 'UnloadDomain'):
            return 0
        if method in ('GetDefaultDomain', 'CurrentDomain', 'CreateDomain', 'CreateDomainEx'):
            return self._com_new(('_AppDomain',), {}, 'IUnknown', a[-1])
        if method == 'ExecuteInDefaultAppDomain':
            data = self._assembly_file(self._text(a[0], True, 1024))
            if data[:2] != b'MZ':
                return 0x80070002
            self._assembly_started({'assembly': data})
            return self._com_scalar(a[4], 0) if a[4] else 0
        return None

    def _com_assembly(self, interface, method, state, a):
        if method in ('Load_3', 'Load_4', 'Load_5'):
            kind, size, place, bounds, count = self.com_arrays.get(a[0], (0, 0, 0, (), 0))
            if kind not in (VT_UI1, 16) or len(bounds) != 1:
                return E_INVALIDARG
            return self._assembly_loaded(self._bytes(place, count), a[-1])
        if method.startswith('ExecuteAssembly'):
            data = self._assembly_file(self._com_bstr(a[0], 1024))
            if data[:2] != b'MZ':
                return 0x80070002
            self._assembly_started({'assembly': data})
            return self._com_scalar(a[-1], 0) if a[-1] else 0
        if method == 'get_EntryPoint':
            if is_dll(state['assembly']):
                self._wp(a[0], 0)
                return 0
            return self._com_out('_MethodInfo', state, a[0])
        if interface == '_Assembly' and method in ('GetType_2', 'GetType_3'):
            return self._com_out('_Type', state, a[-1])
        if interface == '_Type' and method.startswith('GetMethod') and method != 'GetMethods':
            return self._com_out('_MethodInfo', state, a[-1])
        if method == 'GetParameters':  # A Main that takes the command line.
            array = self._array_make(VT_UNKNOWN, ((1, 0),))
            self._wp(a[0], array)
            return 0 if array else E_OUTOFMEMORY
        if method.startswith(('InvokeMember', 'Invoke_')):
            self._assembly_started(state)
            return self.api_VariantInit((a[-1],)) if a[-1] else 0
        return None

    # Streams over global memory, and the pictures that splash screens load from them

    def _stream(self, block, size, out):
        return self._com_out('IStream', {'memory': {'block': block, 'size': size}, 'at': 0}, out)

    def _stream_size(self, memory, size):
        """Make the memory behind a stream hold this many bytes."""
        if size > self.blocks.get(memory['block'], (0, 0))[0]:
            block = self._grow(memory['block'], size) if memory['block'] else self._heap(size)
            if not block:
                return False
            memory['block'] = block
        memory['size'] = size
        return True

    def api_CreateStreamOnHGlobal(self, a):
        return self._stream(a[0], self.api_GlobalSize(a) if a[0] else 0, a[2])

    def api_SHCreateMemStream(self, a):
        size, out = a[1] & DWORD if a[0] else 0, self._heap(self.PTR)
        block = self._heap(size) if size else 0
        if size and block:
            self.mu.mem_write(block, self._bytes(a[0], size))
        return self._rp(out) if out and not self._stream(block, size, out) else 0

    def api_GetHGlobalFromStream(self, a):
        stream = self.com_objects.get(a[0])
        if stream is None or 'memory' not in stream.state or not a[1]:
            return E_INVALIDARG
        memory = stream.state['memory']
        if not memory['block'] and not self._stream_size(memory, 0) or not memory['block']:
            memory['block'] = self._heap(1)
        self._wp(a[1], memory['block'])
        return 0

    def _stream_read(self, state, size):
        memory, at = state['memory'], state['at']
        data = self._bytes(memory['block'] + at, max(0, min(size, memory['size'] - at)))
        state['at'] += len(data)
        return data

    def _stream_write(self, state, data):
        memory, end = state['memory'], state['at'] + len(data)
        if end > MAX_DISK or end > memory['size'] and not self._stream_size(memory, end):
            return 0
        self.mu.mem_write(memory['block'] + state['at'], data)
        state['at'] = end
        return len(data)

    def _com_stream(self, interface, method, state, a):
        memory = state['memory']
        if method == 'Read':
            data = self._stream_read(state, a[1] & DWORD)
            self.mu.mem_write(a[0], data)
            if a[2]:
                self._w32(a[2], len(data))
            return 0
        if method == 'Write':
            data = self._bytes(a[0], a[1] & DWORD)
            done = self._stream_write(state, data)
            if a[2]:
                self._w32(a[2], done)
            return 0 if done == len(data) else 0x80030070  # STG_E_MEDIUMFULL
        if method == 'Seek':
            start = {0: 0, 1: state['at'], 2: memory['size']}.get(a[1] & DWORD)
            place = None if start is None else start + (a[0] - (1 << 64) if a[0] >> 63 else a[0])
            if place is None or place < 0:
                return 0x80030001 if place is None else 0x80030019  # STG_E_INVALIDFUNCTION, STG_E_SEEKERROR
            state['at'] = place
            return self._com_scalar(a[2], place, 8) if a[2] else 0
        if method == 'SetSize':
            return 0 if a[0] <= MAX_DISK and self._stream_size(memory, a[0]) else 0x80030070
        if method == 'CopyTo':
            target = self.com_objects.get(a[0])
            if target is None or 'memory' not in target.state:
                return E_NOTIMPL
            data = self._stream_read(state, a[1])
            done = self._stream_write(target.state, data)
            for out, size in ((a[2], len(data)), (a[3], done)):
                if out:
                    self._com_scalar(out, size, 8)
            return 0 if done == len(data) else 0x80030070
        if method == 'Stat':
            if not a[0]:
                return 0x80030009  # STG_E_INVALIDPOINTER
            self._wp(a[0], 0, 2)  # No name, and a stream.
            self.mu.mem_write(a[0] + 2 * self.PTR, struct.pack('<Q', memory['size']) + bytes(56))
            return 0
        if method == 'Clone':
            return self._com_out('IStream', {'memory': memory, 'at': state['at']}, a[0])
        return 0 if method in ('Commit', 'Revert') else 0x80030001

    def api_OleLoadPicture(self, a):
        stream = self.com_objects.get(a[0])
        if stream is None or 'memory' not in stream.state or not a[4]:
            return E_POINTER
        self._wp(a[4], 0)
        size = a[1] & DWORD
        data = self._stream_read(stream.state, size or MAX_DISK)
        picture = self._stored_picture(data)
        if picture is None:
            return 0x800A01E1  # CTL_E_INVALIDPICTURE
        return self._com_new(('IPicture',), {'picture': picture, 'handle': 0}, self._com_iid(a[3]), a[4])

    def api_OleLoadPictureEx(self, a):
        return self.api_OleLoadPicture([*a[:4], a[7]])

    def _com_picture(self, interface, method, state, a):
        kind, bitmap = state['picture']
        if method == 'get_Handle':
            state['handle'] = state['handle'] or self._new_bitmap(bitmap)
            return self._com_scalar(a[0], state['handle'])
        if method in ('get_Width', 'get_Height'):
            pixels = bitmap.width if method == 'get_Width' else bitmap.height
            return self._com_scalar(a[0], (pixels * 2540 + 48) // 96)  # In hundredths of a millimeter.
        if method == 'get_Type':
            return self._com_scalar(a[0], kind, 2)
        if method in ('get_hPal', 'get_CurDC', 'get_KeepOriginalFormat', 'get_Attributes'):
            return self._com_scalar(a[0], 0)
        return 0 if method in ('Render', 'set_hPal', 'put_KeepOriginalFormat', 'PictureChanged') else None


# WMI data comes from the same desktop facts used by registry and native probes.
def _wmi_type(value):
    if isinstance(value, bool):
        return 11, value
    if isinstance(value, int):
        return 19, value
    if isinstance(value, list):
        return 0x2008, value
    return 8, str(value)


def _pc_rows(name, *rows, namespace='cimv2'):
    return (namespace, name.casefold()), (name, lambda box: rows)


def _cim_date(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).strftime('%Y%m%d%H%M%S.000000+000')


def _rows_process(box):
    known_paths = {ntpath.basename(path).casefold(): path for path in pc.PC_FILES}
    for pid, parent, name in box._processes():
        if pid:
            path = box.start.program if pid == PROCESS_ID else known_paths.get(name.casefold())
            yield {'Name': name, 'Caption': name, 'ProcessId': pid, 'ParentProcessId': parent, 'Handle': str(pid),
                   'ExecutablePath': (8, path), 'CommandLine': (8, box.start.command if pid == PROCESS_ID else None)}
    for child in islice(box.children.values(), MAX_ITEMS):
        if child.exit_code is None:
            yield {'Name': child.name, 'Caption': child.name, 'ProcessId': child.pid, 'ParentProcessId': PROCESS_ID,
                   'Handle': str(child.pid), 'ExecutablePath': (8, child.path), 'CommandLine': (8, None)}


BIOS_DATE = datetime.strptime(pc.BIOS['date'], '%m/%d/%Y').replace(tzinfo=timezone.utc).timestamp()
OS_KEY = pc.REGISTRY[r'software\microsoft\windows nt\currentversion']
DEFENDER = next(service for service in pc.SERVICES_OF_THE_PC if service['name'] == 'WinDefend')
WMI_CLASSES = dict((
    (('cimv2', 'win32_process'), ('Win32_Process', _rows_process)),
    _pc_rows('Win32_Processor', dict(Name=pc.CPU['brand'], Caption=pc.CPU['identifier'], Manufacturer=pc.CPU['vendor'],
                                    MaxClockSpeed=pc.CPU['mhz'], CurrentClockSpeed=pc.CPU['mhz'], Architecture=(18, 9),
                                    NumberOfCores=pc.CPU['cores'], NumberOfLogicalProcessors=pc.CPU['threads'],
                                    ProcessorId=pc.CPU['id'], SocketDesignation=pc.CPU['socket'], AddressWidth=(18, 64),
                                    DataWidth=(18, 64), DeviceID='CPU0')),
    _pc_rows('Win32_ComputerSystem', dict(Manufacturer=pc.MACHINE['maker'], Model=pc.MACHINE['product'], SystemType='x64-based PC',
                                         TotalPhysicalMemory=(21, pc.INSTALLED_MEMORY), Domain=pc.WORKGROUP,
                                         UserName=pc.HOST + '\\' + pc.USER, Name=pc.HOST, DNSHostName=pc.HOST,
                                         PartOfDomain=False, NumberOfProcessors=1, NumberOfLogicalProcessors=pc.CPU['threads'])),
    _pc_rows('Win32_ComputerSystemProduct', dict(Vendor=pc.MACHINE['maker'], Name=pc.MACHINE['product'], UUID=pc.MACHINE['uuid'].upper(),
                                                IdentifyingNumber=pc.MACHINE['serial'], Version=pc.MACHINE['version'])),
    _pc_rows('Win32_BIOS', dict(Manufacturer=pc.BIOS['vendor'], Name=pc.BIOS['version'], Version=pc.BIOS['version'],
                               SMBIOSBIOSVersion=pc.BIOS['version'], ReleaseDate=(101, _cim_date(BIOS_DATE)),
                               SerialNumber=pc.MACHINE['serial'], SMBIOSPresent=True, SMBIOSMajorVersion=(18, 3),
                               SMBIOSMinorVersion=(18, 3), BIOSVersion=[pc.BIOS['version']])),
    _pc_rows('Win32_BaseBoard', dict(Manufacturer=pc.BOARD['maker'], Product=pc.BOARD['product'], Version=pc.BOARD['version'],
                                    SerialNumber=pc.BOARD['serial'])),
    _pc_rows('Win32_DiskDrive', dict(Model=pc.DISK['model'], Caption=pc.DISK['model'], SerialNumber=pc.DISK['serial'],
                                    Size=(21, pc.DISK['size']), FirmwareRevision=pc.DISK['firmware'],
                                    MediaType='Fixed hard disk media', DeviceID=r'\\.\PHYSICALDRIVE0', PNPDeviceID=pc.DISK['enum'],
                                    InterfaceType='SCSI', Index=0, BytesPerSector=512)),
    _pc_rows('Win32_LogicalDisk', dict(DeviceID='C:', Size=(21, pc.DISK_SIZE), FreeSpace=(21, pc.DISK_FREE),
                                      DriveType=3, FileSystem='NTFS', VolumeSerialNumber=f'{pc.VOLUME:08X}', VolumeName='Windows')),
    _pc_rows('Win32_VideoController', dict(Name=pc.GPU['name'], Caption=pc.GPU['name'], AdapterCompatibility=pc.GPU['maker'],
                                          DriverVersion=pc.GPU['driver'], AdapterRAM=min(pc.GPU['memory'], DWORD),
                                          CurrentHorizontalResolution=pc.SCREEN[0], CurrentVerticalResolution=pc.SCREEN[1],
                                          CurrentRefreshRate=pc.MONITOR['hz'], CurrentBitsPerPixel=pc.MONITOR['bits'],
                                          PNPDeviceID=next(path for path, kind, *_ in pc.DEVICES if kind == 'Display'))),
    _pc_rows('Win32_PhysicalMemory', *(dict(Capacity=(21, module['size']), Speed=module['speed'], Manufacturer=module['maker'],
                                          PartNumber=module['part'], SerialNumber=module['serial'], DeviceLocator=module['slot'],
                                          BankLabel=module['bank']) for module in pc.MEMORY_MODULES)),
    _pc_rows('Win32_OperatingSystem', dict(Caption='Microsoft ' + OS_KEY['productname'][1], Version='.'.join(map(str, OS_VERSION)),
                                          BuildNumber=str(OS_VERSION[2]), CSName=pc.HOST, RegisteredUser=pc.USER,
                                          LastBootUpTime=(101, _cim_date(pc.BOOTED)), InstallDate=(101, _cim_date(pc.INSTALLED)),
                                          WindowsDirectory=WINDOWS_DIR, SystemDirectory=pc.SYSTEM_DIR, SystemDrive='C:',
                                          OSArchitecture='64-bit', TotalVisibleMemorySize=(21, pc.MEMORY // 1024))),
    _pc_rows('Win32_NetworkAdapterConfiguration', dict(Description=pc.ADAPTER['description'], IPEnabled=True,
                                                      MACAddress=pc.ADAPTER['mac'].hex(':').upper(), Index=pc.ADAPTER['index'],
                                                      IPAddress=[pc.ADAPTER['address']], IPSubnet=[pc.ADAPTER['mask']],
                                                      DefaultIPGateway=[pc.ADAPTER['gateway']])),
    _pc_rows('Win32_PnPEntity', *(dict(DeviceID=path, PNPDeviceID=path, PNPClass=kind, Name=name, Caption=name, Manufacturer=maker,
                                      Service=service, ConfigManagerErrorCode=0) for path, kind, name, maker, service in pc.DEVICES)),
    _pc_rows('AntiVirusProduct', dict(DisplayName='Windows Defender', PathToSignedProductExe=DEFENDER['program'],
                                     ProductState=(19, 397568 if DEFENDER['running'] else 393472)), namespace='securitycenter2'),
))

WQL_SELECT = re.compile(r'\s*select\s+(\*|\w+(?:\s*,\s*\w+)*)\s+from\s+(\w+)(?:\s+where\s+(.*))?\s*', re.I)
WQL_TERM = re.compile(r"""\s*(\w+)\s*(=|!=|<>|like\s+)\s*("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|-?[0-9]+|true\b|false\b)\s*""", re.I)
WQL_JOIN = re.compile(r'(and|or)\s+', re.I)


def _wql(query):
    match = WQL_SELECT.fullmatch(query)
    if not match:
        raise ValueError
    fields, name, where = match.groups()
    selected = None if fields == '*' else tuple(part.strip().casefold() for part in fields.split(','))
    conditions = []
    if where is not None:
        at = 0
        while True:
            term = WQL_TERM.match(where, at)
            if term is None or len(conditions) >= MAX_ITEMS:
                raise ValueError
            field, op, raw = term.groups()
            if raw[0] in "'\"":
                value = re.sub(r"""\\([\\'"])""", r'\1', raw[1:-1])
            elif raw.casefold() in ('true', 'false'):
                value = raw.casefold() == 'true'
            else:
                value = int(raw)
            conditions.append((field.casefold(), op.strip().casefold(), value))
            if term.end() == len(where):
                break
            join = WQL_JOIN.match(where, term.end())
            if not join:
                raise ValueError
            conditions.append(join[1].casefold())
            at = join.end()
    return name, selected, conditions


def _wql_matches(record, conditions):
    group = True
    for term in conditions:
        if term == 'or':
            if group:
                return True
            group = True
        elif isinstance(term, tuple):
            field, op, expected = term
            actual = record[field][1]
            if actual is None:
                group = False
                continue
            if isinstance(expected, str):
                actual, expected = str(actual).casefold(), expected.casefold()
            if op == 'like':
                pattern = ''.join('*' if c == '%' else '?' if c == '_' else {'*': '[*]', '?': '[?]'}.get(c, c) for c in str(expected))
                group &= fnmatch.fnmatchcase(str(actual), pattern)
            else:
                group &= (actual == expected) if op == '=' else (actual != expected)
    return group


def _shortcut_hotkey(value):
    parts = value.upper().split('+')
    modifiers = {'SHIFT': 1, 'CTRL': 2, 'ALT': 4, 'EXT': 8}
    key = parts[-1]
    if len(key) == 1 and key.isascii() and key.isalnum() and all(part in modifiers for part in parts[:-1]):
        return ord(key) | (sum(modifiers[part] for part in set(parts[:-1])) << 8)
    return 0


def _shortcut_data(state):
    target = state.get('Path', '')
    if not target:
        return b''
    # MS-SHLLINK. An absolute drive path gets LinkInfo so it survives moving the shortcut.
    flags = 0x80
    body = b''
    if ntpath.isabs(target) and re.match(r'^[A-Za-z]:', target):
        flags |= 2
        volume = struct.pack('<4I', 17, 3, pc.VOLUME if target[:2].casefold() == 'c:' else 0, 16) + b'\0'
        ansi = target.encode('cp1252', 'replace') + b'\0'
        wide = target.encode('utf-16le', 'surrogatepass') + b'\0\0'
        base = 36 + len(volume)
        suffix = base + len(ansi)
        wide_base = suffix + 1
        body += (struct.pack('<9I', wide_base + len(wide) + 2, 36, 1, 36, base, 0, suffix, wide_base,
                             wide_base + len(wide)) + volume + ansi + b'\0' + wide + b'\0\0')
    else:
        state = {'RelativePath': target, **state}
    for bit, name in ((4, 'Description'), (8, 'RelativePath'), (16, 'WorkingDirectory'), (32, 'Arguments'), (64, 'IconLocation')):
        value = state.get(name)
        if value:
            flags |= bit
            raw = value.encode('utf-16le', 'surrogatepass')
            body += struct.pack('<H', len(raw) // 2) + raw
    return (struct.pack('<I16sIIQQQIIIHHII', 0x4c, SHELL_LINK, flags, 0, 0, 0, 0, 0, state.get('IconIndex', 0) & DWORD,
                        state.get('ShowCmd', 1), state.get('HotkeyCode', state.get('Hotkey', 0)) & 0xffff, 0, 0, 0)
            + body + bytes(4))


def _http_url(url):
    try:
        parsed = urlsplit(url)
        return parsed.scheme in ('http', 'https') and bool(parsed.hostname)
    except ValueError:
        return False


def _win_error(error):
    return 0 if not error else 0x80070000 | (error & 0xffff)


LINK_PROPERTIES = {'File': '', 'Path': '', 'Arguments': '', 'Description': '', 'WorkingDirectory': '',
                  'IconLocation': '', 'RelativePath': '', 'IconIndex': 0, 'ShowCmd': 1, 'Hotkey': 0}
TASK_PROPERTIES = {(interface, prop): (kind, default) for interface, prop, kind, default in (
    ('ITaskSettings', 'Enabled', 'b', True), ('ITaskSettings', 'AllowDemandStart', 'b', True),
    ('ITaskSettings', 'Hidden', 'b', False), ('ITaskSettings', 'Priority', 'n', 7),
    ('IRegistrationInfo', 'Author', 's', ''), ('IRegistrationInfo', 'Description', 's', ''),
    ('IPrincipal', 'UserId', 's', ''), ('IPrincipal', 'RunLevel', 'n', 0),
    ('ITrigger', 'Enabled', 'b', True), ('ITrigger', 'StartBoundary', 's', ''),
    ('ITrigger', 'EndBoundary', 's', ''), ('ITrigger', 'Id', 's', ''),
    ('IExecAction', 'Path', 's', ''), ('IExecAction', 'Arguments', 's', ''),
    ('IExecAction', 'WorkingDirectory', 's', ''), ('IAction', 'Id', 's', ''), ('IAction', 'Type', 'n', 0),
    ('ITrigger', 'Type', 'n', 0), ('ILogonTrigger', 'Delay', 's', ''), ('ILogonTrigger', 'UserId', 's', ''),
    ('IBootTrigger', 'Delay', 's', ''), ('ITimeTrigger', 'RandomDelay', 's', ''), ('ITaskDefinition', 'XmlText', 's', ''),
    ('ITaskDefinition', 'Data', 's', ''), ('IPrincipal', 'LogonType', 'n', 0), ('IPrincipal', 'GroupId', 's', ''),
    ('ITaskSettings', 'StartWhenAvailable', 'b', False), ('ITaskSettings', 'DisallowStartIfOnBatteries', 'b', True),
    ('ITaskSettings', 'StopIfGoingOnBatteries', 'b', True), ('ITaskSettings', 'ExecutionTimeLimit', 's', 'PT72H'),
    ('IRegistrationInfo', 'URI', 's', ''), ('IRegistrationInfo', 'Date', 's', ''), ('IRegistrationInfo', 'Source', 's', ''),
    ('ITaskService', 'Connected', 'b', False), ('ITaskService', 'TargetServer', 's', pc.HOST),
    ('ITaskService', 'ConnectedUser', 's', pc.USER), ('ITaskService', 'ConnectedDomain', 's', pc.HOST),
    ('ITaskService', 'HighestVersion', 'n', 0x10006), ('ITaskFolder', 'Name', 's', ''), ('ITaskFolder', 'Path', 's', ''),
    ('IRunningTask', 'Name', 's', ''), ('IRunningTask', 'Path', 's', ''),
)}


COM_MODELS = {
    **dict.fromkeys(('IWbemLocator', 'IWbemServices', 'ISWbemLocator', 'ISWbemServices', 'IWbemClassObject', 'ISWbemObject',
                     'IEnumWbemClassObject', 'IEnumVARIANT', 'ISWbemObjectSet'), '_com_wmi'),
    **dict.fromkeys(('ITaskService', 'ITaskFolder', 'ITaskDefinition', 'IActionCollection', 'ITriggerCollection', 'IExecAction',
                     'IAction', 'IRegisteredTask', 'IRunningTask', 'IRegistrationInfo', 'ITaskSettings', 'IPrincipal', 'ITrigger',
                     'ILogonTrigger', 'ITimeTrigger', 'IBootTrigger'), '_com_task'),
    **dict.fromkeys(('IShellLinkW', 'IShellLinkA', 'IPersist', 'IPersistFile', 'IWshShortcut'), '_com_shortcut'),
    **dict.fromkeys(('IWshShell', 'IWshShell2', 'IWshShell3', 'IWshExec', 'IShellDispatch', 'IShellDispatch2', 'ICMLuaUtil'), '_com_shell'),
    **dict.fromkeys(('ICLRMetaHost', 'ICLRRuntimeInfo', 'ICorRuntimeHost', 'ICLRRuntimeHost'), '_com_runtime'),
    **dict.fromkeys(('_AppDomain', '_Assembly', '_Type', '_MethodInfo'), '_com_assembly'),
    'IStream': '_com_stream', 'ISequentialStream': '_com_stream', 'IPicture': '_com_picture',
    **dict.fromkeys(('IXMLHTTPRequest', 'IBackgroundCopyManager', 'IBackgroundCopyJob'), '_com_network'),
}
INTEGER_TYPES = (VT_I2, VT_I4, VT_UI1, VT_UI2, VT_UI4, VT_BOOL)
DISPATCH_IDS = {
    'IWshShell': {'specialfolders': 100, 'environment': 200, 'run': 1000, 'popup': 1001, 'createshortcut': 1002,
                  'expandenvironmentstrings': 1006, 'regread': 2000, 'regwrite': 2001, 'regdelete': 2002,
                  'logevent': 3000, 'appactivate': 3010, 'sendkeys': 3011, 'exec': 3012, 'currentdirectory': 3013},
    'IWshShortcut': {'fullname': 0, 'arguments': 1000, 'description': 1001, 'hotkey': 1002, 'iconlocation': 1003,
                     'relativepath': 1004, 'targetpath': 1005, 'windowstyle': 1006, 'workingdirectory': 1007,
                     'load': 2000, 'save': 2001},
    'IWshExec': {'status': 1, 'stdin': 3, 'stdout': 4, 'stderr': 5, 'processid': 6, 'exitcode': 7, 'terminate': 8},
    'ISWbemLocator': {'connectserver': 1, 'security_': 2},
    'ISWbemServices': {name: index for index, name in enumerate(
        ('get', 'getasync', 'delete', 'deleteasync', 'instancesof', 'instancesofasync', 'subclassesof', 'subclassesofasync',
         'execquery', 'execqueryasync', 'associatorsof', 'associatorsofasync', 'referencesto', 'referencestoasync',
         'execnotificationquery', 'execnotificationqueryasync', 'execmethod', 'execmethodasync', 'security_'), 1)},
    'ISWbemObjectSet': {'_newenum': 0xfffffffc, 'item': 0, 'count': 1, 'security_': 4, 'itemindex': 5},
    'IXMLHTTPRequest': {name: index for index, name in enumerate(
        ('open', 'setrequestheader', 'getresponseheader', 'getallresponseheaders', 'send', 'abort', 'status', 'statustext',
         'responsexml', 'responsetext', 'responsebody', 'responsestream', 'readystate', 'onreadystatechange'), 1)},
}
DISPATCH_METHODS = {
    'IWshShell': {'Run': (VT_I4, 'Spp'), 'Exec': (VT_DISPATCH, 'S'), 'RegWrite': (0, 'SPp'),
                 'CreateShortcut': (VT_DISPATCH, 'S'), 'ExpandEnvironmentStrings': (VT_BSTR, 'S'),
                 'get_CurrentDirectory': (VT_BSTR, ''), 'put_CurrentDirectory': (0, 'S')},
    'IWshShortcut': {'Save': (0, ''), 'Load': (0, 'S')},
    'IWshExec': {'get_Status': (VT_I4, ''), 'get_ProcessID': (VT_I4, ''), 'get_ExitCode': (VT_I4, ''), 'Terminate': (0, '')},
    'IXMLHTTPRequest': {'open': (0, 'SSvvv'), 'send': (0, 'v'), 'setRequestHeader': (0, 'SS'), 'abort': (0, ''),
                       'getResponseHeader': (VT_BSTR, 'S'), 'getAllResponseHeaders': (VT_BSTR, ''),
                       'get_status': (VT_I4, ''), 'get_statusText': (VT_BSTR, ''), 'get_readyState': (VT_I4, ''),
                       'get_responseText': (VT_BSTR, ''), 'get_responseXML': (VT_DISPATCH, ''),
                       'get_responseBody': (VT_VARIANT, ''), 'get_responseStream': (VT_VARIANT, '')},
    'IShellDispatch2': {'ShellExecute': (0, 'Svvvv')},
    'ISWbemLocator': {'ConnectServer': (VT_DISPATCH, 'ssssssni')},
    'ISWbemServices': {'ExecQuery': (VT_DISPATCH, 'Ssni'), 'InstancesOf': (VT_DISPATCH, 'Sni'),
                      'Get': (VT_DISPATCH, 'Sni'), 'ExecMethod': (VT_DISPATCH, 'SSini')},
    'ISWbemObjectSet': {'get_Count': (VT_I4, ''), 'get__NewEnum': (VT_UNKNOWN, ''), 'ItemIndex': (VT_DISPATCH, 'N')},
    'ISWbemObject': {'Clone_': (VT_DISPATCH, ''), 'SpawnInstance_': (VT_DISPATCH, 'n')},
    'ITaskService': {'Connect': (0, 'vvvv'), 'GetFolder': (VT_DISPATCH, 'S'), 'NewTask': (VT_DISPATCH, 'N')},
    'ITaskFolder': {'RegisterTask': (VT_DISPATCH, 'SSNVVNv'), 'RegisterTaskDefinition': (VT_DISPATCH, 'SINVVNv'),
                    'GetFolder': (VT_DISPATCH, 'S'), 'CreateFolder': (VT_DISPATCH, 'Sv'), 'DeleteFolder': (0, 'SN'),
                    'DeleteTask': (0, 'SN'), 'GetTask': (VT_DISPATCH, 'S')},
    'IActionCollection': {'Create': (VT_DISPATCH, 'N'), 'get_Item': (VT_DISPATCH, 'N'), 'Remove': (0, 'V'),
                          'Clear': (0, ''), 'get_Count': (VT_I4, '')},
    'ITriggerCollection': {'Create': (VT_DISPATCH, 'N'), 'get_Item': (VT_DISPATCH, 'N'), 'Remove': (0, 'V'),
                           'Clear': (0, ''), 'get_Count': (VT_I4, '')},
    'IRegisteredTask': {'Run': (VT_DISPATCH, 'v'), 'RunEx': (VT_DISPATCH, 'VNNs'), 'get_Definition': (VT_DISPATCH, ''),
                        'get_Name': (VT_BSTR, ''), 'get_Path': (VT_BSTR, ''), 'get_Xml': (VT_BSTR, ''),
                        'get_Enabled': (VT_BOOL, ''), 'put_Enabled': (0, 'N'), 'get_State': (VT_I4, '')},
    'ITaskDefinition': {f'get_{name}': (VT_DISPATCH, '') for name in ('RegistrationInfo', 'Triggers', 'Settings', 'Principal', 'Actions')},
}


def _dispatch_name(method):
    return method.name.removeprefix('get_').removeprefix('put_').casefold()


def _dispatch_entries(interface, state):
    ids = DISPATCH_IDS.get('IWshShell' if interface.startswith('IWshShell') else interface, {})
    entries = {}
    for i, method in enumerate(INTERFACES[interface].methods[7:], 1):
        name = _dispatch_name(method)
        entries.setdefault(name, ids.get(name, 0xfffffffc if name == '_newenum' else 0x60020000 + i - 1))
    if interface == 'ISWbemObject':
        for i, key in enumerate(state['values'], 1):
            entries.setdefault(key, 0x10000 + i)
    return entries


def _dispatch_signature(interface, method):
    method_interface = 'IWshShell' if interface.startswith('IWshShell') else interface
    found = DISPATCH_METHODS.get(method_interface, {}).get(method)
    if found is not None:
        return found
    operation, _, prop = method.partition('_')
    if operation not in ('get', 'put'):
        return 0, None
    if interface == 'IWshShortcut' and prop in ('TargetPath', 'FullName', 'WindowStyle', *LINK_PROPERTIES):
        kind = 'n' if prop == 'WindowStyle' else 's'
    else:
        kind = _task_property(interface, prop)[0]
    if kind is None:
        return 0, None
    variant = {'n': VT_I4, 's': VT_BSTR, 'b': VT_BOOL}[kind]
    return (variant, '') if operation == 'get' else (0, 'S' if kind == 's' else 'N')

def _task_property(interface, name):
    for owner in (interface, *INTERFACES[interface].bases):
        if (owner, name) in TASK_PROPERTIES:
            return TASK_PROPERTIES[owner, name]
    return None, None
