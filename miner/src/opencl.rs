//! Runtime-loaded OpenCL 1.2 backend. No GPU SDK or import library is needed
//! to build CPU binaries. All device solutions are rehashed by canonical CPU
//! SHA-256d before they can leave this module. No production readiness claim.
use std::{
    ffi::{CString, c_char, c_void},
    ptr,
};

type Handle = *mut c_void;
type ClInt = i32;
type Info = unsafe extern "system" fn(Handle, u32, usize, *mut c_void, *mut usize) -> ClInt;

struct Library(Handle);
#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryExW(name: *const u16, file: Handle, flags: u32) -> Handle;
    fn GetProcAddress(module: Handle, name: *const c_char) -> Handle;
    fn FreeLibrary(module: Handle) -> i32;
}
#[cfg(unix)]
#[cfg_attr(not(target_os = "macos"), link(name = "dl"))]
unsafe extern "C" {
    fn dlopen(name: *const c_char, flags: i32) -> Handle;
    fn dlsym(module: Handle, name: *const c_char) -> Handle;
    fn dlclose(module: Handle) -> i32;
}
impl Library {
    fn open() -> Result<Self, String> {
        #[cfg(windows)]
        let module = unsafe {
            let name: Vec<u16> = "OpenCL.dll\0".encode_utf16().collect();
            // Search System32 only; never load a same-name DLL from cwd.
            LoadLibraryExW(name.as_ptr(), ptr::null_mut(), 0x800)
        };
        #[cfg(target_os = "macos")]
        let module = unsafe {
            dlopen(
                c"/System/Library/Frameworks/OpenCL.framework/OpenCL".as_ptr(),
                2,
            )
        };
        #[cfg(all(unix, not(target_os = "macos")))]
        let module = unsafe { dlopen(c"libOpenCL.so.1".as_ptr(), 2) };
        if module.is_null() {
            Err("OpenCL ICD loader unavailable".into())
        } else {
            Ok(Self(module))
        }
    }
    fn symbol(&self, name: &str) -> Result<Handle, String> {
        let name = CString::new(name).map_err(|_| "invalid symbol")?;
        #[cfg(windows)]
        let value = unsafe { GetProcAddress(self.0, name.as_ptr()) };
        #[cfg(unix)]
        let value = unsafe { dlsym(self.0, name.as_ptr()) };
        if value.is_null() {
            Err(format!("OpenCL symbol missing: {}", name.to_string_lossy()))
        } else {
            Ok(value)
        }
    }
}
impl Drop for Library {
    fn drop(&mut self) {
        unsafe {
            #[cfg(windows)]
            {
                FreeLibrary(self.0);
            }
            #[cfg(unix)]
            {
                dlclose(self.0);
            }
        }
    }
}
macro_rules! api {
    ($( $name:ident : $ty:ty ),* $(,)?) => {
        pub(super) struct Api { $( pub(super) $name: $ty, )* _library: Library }
        impl Api {
            pub(super) fn load() -> Result<Self, String> {
                let library = Library::open()?;
                Ok(Self { $( $name: unsafe { std::mem::transmute::<Handle, $ty>(library.symbol(stringify!($name))?) }, )* _library: library })
            }
        }
    }
}
#[allow(non_snake_case)]
mod ffi {
    use super::*;
    api! {
        clGetPlatformIDs: unsafe extern "system" fn(u32, *mut Handle, *mut u32) -> ClInt,
        clGetDeviceIDs: unsafe extern "system" fn(Handle, u64, u32, *mut Handle, *mut u32) -> ClInt,
        clGetDeviceInfo: Info,
        clCreateContext: unsafe extern "system" fn(*const isize, u32, *const Handle, Handle, Handle, *mut ClInt) -> Handle,
        clCreateCommandQueue: unsafe extern "system" fn(Handle, Handle, u64, *mut ClInt) -> Handle,
        clCreateProgramWithSource: unsafe extern "system" fn(Handle, u32, *const *const c_char, *const usize, *mut ClInt) -> Handle,
        clBuildProgram: unsafe extern "system" fn(Handle, u32, *const Handle, *const c_char, Handle, Handle) -> ClInt,
        clGetProgramBuildInfo: unsafe extern "system" fn(Handle, Handle, u32, usize, Handle, *mut usize) -> ClInt,
        clCreateKernel: unsafe extern "system" fn(Handle, *const c_char, *mut ClInt) -> Handle,
        clCreateBuffer: unsafe extern "system" fn(Handle, u64, usize, Handle, *mut ClInt) -> Handle,
        clSetKernelArg: unsafe extern "system" fn(Handle, u32, usize, *const c_void) -> ClInt,
        clEnqueueWriteBuffer: unsafe extern "system" fn(Handle, Handle, u32, usize, usize, *const c_void, u32, *const Handle, *mut Handle) -> ClInt,
        clEnqueueReadBuffer: unsafe extern "system" fn(Handle, Handle, u32, usize, usize, Handle, u32, *const Handle, *mut Handle) -> ClInt,
        clEnqueueNDRangeKernel: unsafe extern "system" fn(Handle, Handle, u32, *const usize, *const usize, *const usize, u32, *const Handle, *mut Handle) -> ClInt,
        clReleaseMemObject: unsafe extern "system" fn(Handle) -> ClInt,
        clReleaseKernel: unsafe extern "system" fn(Handle) -> ClInt,
        clReleaseProgram: unsafe extern "system" fn(Handle) -> ClInt,
        clReleaseCommandQueue: unsafe extern "system" fn(Handle) -> ClInt,
        clReleaseContext: unsafe extern "system" fn(Handle) -> ClInt,
    }
}
use ffi::Api;

fn check(code: ClInt, action: &str) -> Result<(), String> {
    if code == 0 {
        Ok(())
    } else {
        Err(format!("OpenCL {action} failed ({code})"))
    }
}

#[derive(Debug)]
pub struct Device {
    pub index: usize,
    pub name: String,
    pub vendor: String,
    pub driver: String,
}

fn device_string(api: &Api, device: Handle, key: u32) -> Result<String, String> {
    let mut size = 0;
    unsafe {
        check(
            (api.clGetDeviceInfo)(device, key, 0, ptr::null_mut(), &mut size),
            "device info size",
        )?;
    }
    if size == 0 || size > 65536 {
        return Err("OpenCL device string size invalid".into());
    }
    let mut bytes = vec![0; size];
    unsafe {
        check(
            (api.clGetDeviceInfo)(
                device,
                key,
                size,
                bytes.as_mut_ptr().cast(),
                ptr::null_mut(),
            ),
            "device info",
        )?;
    }
    Ok(String::from_utf8_lossy(&bytes)
        .trim_end_matches('\0')
        .to_owned())
}

fn devices(api: &Api) -> Result<Vec<Handle>, String> {
    let mut count = 0;
    let code = unsafe { (api.clGetPlatformIDs)(0, ptr::null_mut(), &mut count) };
    if code == -1001 {
        return Ok(Vec::new());
    }
    check(code, "platform enumeration")?;
    if count > 1024 {
        return Err("OpenCL platform count exceeds limit".into());
    }
    if count == 0 {
        return Ok(Vec::new());
    }
    let mut platforms = vec![ptr::null_mut(); count as usize];
    unsafe {
        check(
            (api.clGetPlatformIDs)(count, platforms.as_mut_ptr(), ptr::null_mut()),
            "platform list",
        )?;
    }
    let mut result = Vec::new();
    for platform in platforms {
        let mut count = 0;
        let code = unsafe { (api.clGetDeviceIDs)(platform, 4, 0, ptr::null_mut(), &mut count) }; // GPU only
        if code == -1 {
            continue;
        }
        check(code, "GPU enumeration")?;
        if count > 1024 || result.len() + count as usize > 1024 {
            return Err("OpenCL GPU count exceeds limit".into());
        }
        if count == 0 {
            continue;
        }
        let mut found = vec![ptr::null_mut(); count as usize];
        unsafe {
            check(
                (api.clGetDeviceIDs)(platform, 4, count, found.as_mut_ptr(), ptr::null_mut()),
                "GPU list",
            )?;
        }
        result.extend(found);
    }
    Ok(result)
}

pub fn discover() -> Result<Vec<Device>, String> {
    let api = Api::load()?;
    devices(&api)?
        .into_iter()
        .enumerate()
        .map(|(index, device)| {
            Ok(Device {
                index,
                name: device_string(&api, device, 0x102b)?,
                vendor: device_string(&api, device, 0x102c)?,
                driver: device_string(&api, device, 0x102d)?,
            })
        })
        .collect()
}

// This exact Windows combination reproducibly raises an illegal instruction
// inside Intel's compiler while initializing the miner's OpenCL kernel.
fn intel_620_compiler_fault(name: &str, vendor: &str, driver: &str) -> bool {
    name.trim().eq_ignore_ascii_case("Intel(R) UHD Graphics 620")
        && vendor.trim().eq_ignore_ascii_case("Intel(R) Corporation")
        && driver.trim() == "31.0.101.2134"
}

pub struct OpenCl {
    api: Api,
    context: Handle,
    queue: Handle,
    program: Handle,
    search: Handle,
    audit: Handle,
    buffers: Vec<Handle>,
    header: Handle,
    target: Handle,
    output: Handle,
    audit_output: Handle,
}
impl Drop for OpenCl {
    fn drop(&mut self) {
        unsafe {
            for buffer in self.buffers.drain(..) {
                (self.api.clReleaseMemObject)(buffer);
            }
            if !self.search.is_null() {
                (self.api.clReleaseKernel)(self.search);
            }
            if !self.audit.is_null() {
                (self.api.clReleaseKernel)(self.audit);
            }
            if !self.program.is_null() {
                (self.api.clReleaseProgram)(self.program);
            }
            if !self.queue.is_null() {
                (self.api.clReleaseCommandQueue)(self.queue);
            }
            if !self.context.is_null() {
                (self.api.clReleaseContext)(self.context);
            }
        }
    }
}
impl OpenCl {
    pub fn new(index: usize) -> Result<Self, String> {
        let api = Api::load()?;
        let device = *devices(&api)?
            .get(index)
            .ok_or("OpenCL GPU index unavailable")?;
        if cfg!(target_os = "windows") {
            let name = device_string(&api, device, 0x102b)?;
            let vendor = device_string(&api, device, 0x102c)?;
            let driver = device_string(&api, device, 0x102d)?;
            if intel_620_compiler_fault(&name, &vendor, &driver) {
                return Err(format!(
                    "unsupported OpenCL device/driver: {name} ({driver}); use the CPU backend"
                ));
            }
        }
        let mut little_endian = 0u32;
        unsafe {
            check(
                (api.clGetDeviceInfo)(
                    device,
                    0x1026,
                    4,
                    (&mut little_endian as *mut u32).cast(),
                    ptr::null_mut(),
                ),
                "device byte order",
            )?;
        }
        if (little_endian != 0) != cfg!(target_endian = "little") {
            return Err("OpenCL device/host byte order mismatch".into());
        }
        let mut result = Self {
            api,
            context: ptr::null_mut(),
            queue: ptr::null_mut(),
            program: ptr::null_mut(),
            search: ptr::null_mut(),
            audit: ptr::null_mut(),
            buffers: Vec::new(),
            header: ptr::null_mut(),
            target: ptr::null_mut(),
            output: ptr::null_mut(),
            audit_output: ptr::null_mut(),
        };
        unsafe {
            let mut code = 0;
            result.context = (result.api.clCreateContext)(
                ptr::null(),
                1,
                &device,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut code,
            );
            check(code, "create context")?;
            result.queue = (result.api.clCreateCommandQueue)(result.context, device, 0, &mut code);
            check(code, "create queue")?;
            let source = include_str!("sha256d.cl");
            let source_ptr = source.as_ptr().cast();
            result.program = (result.api.clCreateProgramWithSource)(
                result.context,
                1,
                &source_ptr,
                &source.len(),
                &mut code,
            );
            check(code, "create program")?;
            let mut code = (result.api.clBuildProgram)(
                result.program,
                1,
                &device,
                c"-cl-std=CL1.2".as_ptr(),
                ptr::null_mut(),
                ptr::null_mut(),
            );
            if code != 0 {
                let mut log = vec![0u8; 16384];
                (result.api.clGetProgramBuildInfo)(
                    result.program,
                    device,
                    0x1183,
                    log.len(),
                    log.as_mut_ptr().cast(),
                    ptr::null_mut(),
                );
                return Err(format!(
                    "OpenCL build failed ({code}): {}",
                    String::from_utf8_lossy(&log).trim_end_matches('\0')
                ));
            }
            result.search =
                (result.api.clCreateKernel)(result.program, c"search".as_ptr(), &mut code);
            check(code, "search kernel")?;
            result.audit =
                (result.api.clCreateKernel)(result.program, c"audit_hashes".as_ptr(), &mut code);
            check(code, "audit kernel")?;
        }
        result.header = result.buffer(124)?;
        result.target = result.buffer(32)?;
        result.output = result.buffer(8)?;
        result.audit_output = result.buffer(32 * 16)?;
        result.self_test()?; // fail closed before searching any network work
        Ok(result)
    }
    fn buffer(&mut self, bytes: usize) -> Result<Handle, String> {
        let mut code = 0;
        let handle = unsafe {
            (self.api.clCreateBuffer)(self.context, 1, bytes, ptr::null_mut(), &mut code)
        };
        check(code, "buffer allocation")?;
        if handle.is_null() {
            return Err("OpenCL returned null buffer".into());
        }
        self.buffers.push(handle);
        Ok(handle)
    }
    fn write(&self, buffer: Handle, bytes: &[u8]) -> Result<(), String> {
        unsafe {
            check(
                (self.api.clEnqueueWriteBuffer)(
                    self.queue,
                    buffer,
                    1,
                    0,
                    bytes.len(),
                    bytes.as_ptr().cast(),
                    0,
                    ptr::null(),
                    ptr::null_mut(),
                ),
                "buffer write",
            )
        }
    }
    fn read(&self, buffer: Handle, bytes: &mut [u8]) -> Result<(), String> {
        unsafe {
            check(
                (self.api.clEnqueueReadBuffer)(
                    self.queue,
                    buffer,
                    1,
                    0,
                    bytes.len(),
                    bytes.as_mut_ptr().cast(),
                    0,
                    ptr::null(),
                    ptr::null_mut(),
                ),
                "buffer read",
            )
        }
    }
    fn arg<T>(&self, kernel: Handle, index: u32, value: &T) -> Result<(), String> {
        unsafe {
            check(
                (self.api.clSetKernelArg)(
                    kernel,
                    index,
                    std::mem::size_of::<T>(),
                    (value as *const T).cast(),
                ),
                "kernel argument",
            )
        }
    }
    fn launch(&self, kernel: Handle, count: usize) -> Result<(), String> {
        unsafe {
            check(
                (self.api.clEnqueueNDRangeKernel)(
                    self.queue,
                    kernel,
                    1,
                    ptr::null(),
                    &count,
                    ptr::null(),
                    0,
                    ptr::null(),
                    ptr::null_mut(),
                ),
                "kernel enqueue",
            )
        }
    }
    pub fn self_test(&mut self) -> Result<(), String> {
        for seed in [0u8, 17, 255] {
            let mut header: [u8; 124] =
                std::array::from_fn(|i| (i as u8).wrapping_mul(19).wrapping_add(seed));
            self.write(self.header, &header)?;
            for base in [0, u32::MAX as u64 - 3, u64::MAX - 15] {
                self.arg(self.audit, 0, &self.header)?;
                self.arg(self.audit, 1, &base)?;
                self.arg(self.audit, 2, &1u64)?;
                self.arg(self.audit, 3, &self.audit_output)?;
                self.launch(self.audit, 16)?;
                let mut hashes = [0u8; 512];
                self.read(self.audit_output, &mut hashes)?;
                for i in 0..16 {
                    header[116..].copy_from_slice(&(base + i as u64).to_le_bytes());
                    if crate::protocol::sha256d(&header) != hashes[i * 32..i * 32 + 32] {
                        return Err(format!(
                            "OpenCL SHA-256d self-test mismatch at nonce {}",
                            base + i as u64
                        ));
                    }
                }
            }
        }
        Ok(())
    }
    pub fn scan(
        &mut self,
        header: &[u8; 124],
        target: &[u8; 32],
        base: u64,
        stride: u64,
        count: usize,
    ) -> Result<Option<(u64, [u8; 32])>, String> {
        if stride == 0
            || count == 0
            || count > 65536
            || stride
                .checked_mul((count - 1) as u64)
                .and_then(|v| base.checked_add(v))
                .is_none()
        {
            return Err("OpenCL nonce batch overflow or invalid size".into());
        }
        self.write(self.header, header)?;
        self.write(self.target, target)?;
        self.write(self.output, &[0; 8])?;
        self.arg(self.search, 0, &self.header)?;
        self.arg(self.search, 1, &self.target)?;
        self.arg(self.search, 2, &base)?;
        self.arg(self.search, 3, &stride)?;
        self.arg(self.search, 4, &self.output)?;
        self.launch(self.search, count)?;
        let mut output = [0; 8];
        self.read(self.output, &mut output)?;
        let flag = u32::from_ne_bytes(output[..4].try_into().unwrap());
        if flag == 0 {
            return Ok(None);
        }
        let i = u32::from_ne_bytes(output[4..].try_into().unwrap()) as usize;
        if flag != 1 || i >= count {
            return Err("OpenCL returned invalid solution index".into());
        }
        let nonce = base + i as u64 * stride;
        let mut canonical = *header;
        canonical[116..].copy_from_slice(&nonce.to_le_bytes());
        let hash = crate::protocol::sha256d(&canonical);
        if hash > *target {
            return Err("OpenCL solution failed canonical CPU verification".into());
        }
        Ok(Some((nonce, hash)))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    #[ignore = "requires explicit healthy OpenCL GPU runner; records hardware execution only when selected"]
    fn hardware_differential_sha256d_and_search() {
        let mut gpu = super::OpenCl::new(0).expect("qualified GPU runner must expose GPU 0");
        let header = [0u8; 124];
        let (nonce, hash) = gpu
            .scan(&header, &[0xff; 32], u64::MAX - 127, 1, 128)
            .unwrap()
            .unwrap();
        let mut bytes = header;
        bytes[116..].copy_from_slice(&nonce.to_le_bytes());
        assert_eq!(hash, crate::protocol::sha256d(&bytes));
        assert!(gpu.scan(&header, &[0; 32], 0, 7, 256).unwrap().is_none());
        assert!(gpu.scan(&header, &[0xff; 32], u64::MAX, 1, 2).is_err());
    }
}
