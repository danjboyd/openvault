//! `vaultclient`: the Python binding of vault-client (spec § Client
//! libraries, Python; docs/m4-plan.md step 4).
//!
//! ```python
//! with vaultclient.fetch("db/prod/password") as s:
//!     s.use(lambda mv: connect(password_bytes=mv))   # mv: read-only memoryview
//! ```
//!
//! - The bytes stay in the core's locked buffer. `use(fn)` lends `fn` a
//!   read-only `memoryview` over it, through the buffer protocol; that is
//!   the only way to reach them besides `expose_as_str_unsafe()`.
//! - The view is released when `use` returns. If any view outlives it (a
//!   slice the callback kept), the secret is zeroed at once and `use`
//!   raises: a kept view then reads zeros, never the secret. The buffer is
//!   unmapped when the last view is gone.
//! - `repr`/`str` redact; pickling and copying raise; `close()` and the
//!   context manager wipe at once.
//! - A secret fetched before `os.fork()` raises in the child (the child's
//!   copy of the buffer reads as zeros anyway).

use core::ffi::{c_int, c_void};
use pyo3::create_exception;
use pyo3::exceptions::{PyBufferError, PyException, PyOSError, PyTypeError};
use pyo3::ffi;
use pyo3::prelude::*;
use pyo3::types::{PyMemoryView, PyString};
use std::sync::{Mutex, MutexGuard};
use vault_client::{Error, Secret};

create_exception!(
    vaultclient,
    VaultError,
    PyException,
    "Any vaultclient failure."
);
create_exception!(
    vaultclient,
    Refused,
    VaultError,
    "The agent or vault refused; `code` is the protocol error code."
);
create_exception!(
    vaultclient,
    BadName,
    VaultError,
    "The secret name is not valid."
);
create_exception!(
    vaultclient,
    AgentError,
    VaultError,
    "vault-agent could not be reached, or the connection failed."
);
create_exception!(
    vaultclient,
    ProtocolError,
    VaultError,
    "vault-agent sent something malformed."
);

fn to_py(py: Python<'_>, e: &Error) -> PyErr {
    let msg = e.to_string();
    match e {
        Error::Refused(code) => {
            let err = Refused::new_err(msg);
            // Best effort: the message already carries the code's meaning.
            let _ = err.value(py).setattr("code", *code);
            err
        }
        Error::BadName => BadName::new_err(msg),
        Error::Agent(_) => AgentError::new_err(msg),
        Error::Protocol => ProtocolError::new_err(msg),
        Error::Memory | Error::Cleared => VaultError::new_err(msg),
    }
}

#[allow(
    clippy::struct_excessive_bools,
    reason = "independent flags of one small state machine"
)]
struct State {
    /// `None` once released.
    secret: Option<Secret>,
    /// Inside `use()`.
    in_use: bool,
    /// One view may be granted: the one `use()` itself asks for. The
    /// callback's slices reuse it, so no other code (another thread while
    /// the callback has released the GIL) can get a view of its own.
    grant: bool,
    /// `close()` was called during `use()`: release when it returns.
    close_pending: bool,
    /// Live buffer-protocol exports.
    exports: usize,
    closed: bool,
}

/// A fetched secret. Reach the bytes only inside [`PySecret::use_`].
#[pyclass(module = "vaultclient", name = "Secret", frozen)]
struct PySecret {
    state: Mutex<State>,
    version: u64,
    /// The process that fetched it.
    pid: u32,
}

impl core::fmt::Debug for PySecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("vaultclient.Secret(redacted)")
    }
}

impl PySecret {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn check_process(&self) -> PyResult<()> {
        if self.pid == std::process::id() {
            Ok(())
        } else {
            Err(VaultError::new_err(
                "this secret was fetched by another process (fork); fetch it again",
            ))
        }
    }

    /// Zero now; unmap now if no view is alive, else when the last goes.
    fn release(st: &mut State) {
        st.closed = true;
        if st.exports == 0 {
            st.secret = None;
        } else if let Some(s) = st.secret.as_mut() {
            s.clear();
        }
    }
}

const REDACTED: &str = "<vaultclient.Secret: redacted>";

#[pymethods]
#[allow(
    clippy::unused_self,
    reason = "Python's dunder methods are instance methods"
)]
impl PySecret {
    /// The secret's version.
    #[getter]
    fn version(&self) -> u64 {
        self.version
    }

    /// True once closed.
    #[getter]
    fn closed(&self) -> bool {
        self.lock().closed
    }

    /// Call `fn(view)` with a read-only memoryview of the bytes and return
    /// its result. The view is released when this returns.
    #[pyo3(name = "use")]
    fn use_(slf: &Bound<'_, Self>, f: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let me = slf.get();
        me.check_process()?;
        {
            let mut st = me.lock();
            if st.closed || st.secret.is_none() {
                return Err(VaultError::new_err("secret is closed"));
            }
            if st.in_use {
                return Err(VaultError::new_err("use() is already running"));
            }
            st.in_use = true;
            st.grant = true;
        }
        let res = PyMemoryView::from(slf.as_any()).and_then(|mv| {
            let r = f.call1((mv.clone(),));
            // Fails only if the callback took further buffers from this
            // view; the export count below catches that and slices too.
            let _ = mv.call_method0("release");
            r
        });
        let mut st = me.lock();
        st.in_use = false;
        st.grant = false;
        if st.exports > 0 {
            Self::release(&mut st);
            return Err(VaultError::new_err(
                "a view of the secret outlived use(); the secret has been wiped",
            ));
        }
        if st.close_pending {
            Self::release(&mut st);
        }
        res.map(Bound::unbind)
    }

    /// Wipe and release now; during `use()` (from the callback or another
    /// thread), as soon as it returns. Safe to call more than once.
    fn close(&self) {
        let mut st = self.lock();
        if st.in_use {
            st.close_pending = true;
        } else {
            Self::release(&mut st);
        }
    }

    fn __enter__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    #[pyo3(signature = (*_args))]
    fn __exit__(&self, _args: &Bound<'_, PyAny>) -> bool {
        self.close();
        false
    }

    /// Return the secret as a `str`, for an API that insists on one.
    ///
    /// This leaves an unwipeable copy: Python strings are immutable, may be
    /// interned, and live until the garbage collector frees them, without
    /// being wiped. Prefer `use()`.
    fn expose_as_str_unsafe<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyString>> {
        self.check_process()?;
        let st = self.lock();
        let s = st
            .secret
            .as_ref()
            .filter(|_| !st.closed && !st.close_pending)
            .ok_or_else(|| VaultError::new_err("secret is closed"))?;
        s.expose(|b| {
            core::str::from_utf8(b)
                .map(|t| PyString::new(py, t))
                .map_err(|_| VaultError::new_err("secret is not UTF-8"))
        })
    }

    fn __repr__(&self) -> &'static str {
        REDACTED
    }

    fn __str__(&self) -> &'static str {
        REDACTED
    }

    fn __reduce__(&self) -> PyResult<()> {
        Err(PyTypeError::new_err("vaultclient.Secret cannot be pickled"))
    }

    fn __reduce_ex__(&self, _protocol: &Bound<'_, PyAny>) -> PyResult<()> {
        Err(PyTypeError::new_err("vaultclient.Secret cannot be pickled"))
    }

    fn __getstate__(&self) -> PyResult<()> {
        Err(PyTypeError::new_err("vaultclient.Secret cannot be pickled"))
    }

    fn __copy__(&self) -> PyResult<()> {
        Err(PyTypeError::new_err("vaultclient.Secret cannot be copied"))
    }

    fn __deepcopy__(&self, _memo: &Bound<'_, PyAny>) -> PyResult<()> {
        Err(PyTypeError::new_err("vaultclient.Secret cannot be copied"))
    }

    /// The buffer protocol, granted only inside `use()`, read-only.
    ///
    /// # Safety
    /// `view` is a valid `Py_buffer` from the interpreter, or null.
    #[allow(unsafe_code, reason = "buffer protocol")]
    unsafe fn __getbuffer__(
        slf: Bound<'_, Self>,
        view: *mut ffi::Py_buffer,
        flags: c_int,
    ) -> PyResult<()> {
        if view.is_null() {
            return Err(PyBufferError::new_err("view is null"));
        }
        if flags & ffi::PyBUF_WRITABLE == ffi::PyBUF_WRITABLE {
            return Err(PyBufferError::new_err("the secret is read-only"));
        }
        let me = slf.get();
        if me.pid != std::process::id() {
            return Err(PyBufferError::new_err(
                "this secret was fetched by another process",
            ));
        }
        let (ptr, len) = {
            let mut st = me.lock();
            let open = st.in_use && st.grant && !st.closed;
            let Some(s) = st.secret.as_ref().filter(|_| open) else {
                return Err(PyBufferError::new_err(
                    "the bytes are only available inside Secret.use()",
                ));
            };
            let (p, n) = s.expose(|b| (b.as_ptr(), b.len()));
            let n = isize::try_from(n).map_err(|_| PyBufferError::new_err("too large"))?;
            // Nothing can fail after this point: the export is counted only
            // for a view that is filled.
            st.grant = false;
            st.exports = st.exports.saturating_add(1);
            (p, n)
        };
        // SAFETY: `view` is non-null and the interpreter's to fill. The
        // bytes live in the locked mapping owned by `slf`'s Secret, which
        // is not unmapped while `exports` > 0 (see `release` and
        // `__releasebuffer__`); `obj` holds a reference to `slf`. `shape`
        // and `strides` point into the view itself, as CPython allows.
        unsafe {
            (*view).obj = slf.into_any().into_ptr();
            (*view).buf = ptr.cast_mut().cast::<c_void>();
            (*view).len = len;
            (*view).readonly = 1;
            (*view).itemsize = 1;
            // A static "B": nothing to free in __releasebuffer__.
            (*view).format = if flags & ffi::PyBUF_FORMAT == ffi::PyBUF_FORMAT {
                c"B".as_ptr().cast_mut()
            } else {
                core::ptr::null_mut()
            };
            (*view).ndim = 1;
            (*view).shape = if flags & ffi::PyBUF_ND == ffi::PyBUF_ND {
                &raw mut (*view).len
            } else {
                core::ptr::null_mut()
            };
            (*view).strides = if flags & ffi::PyBUF_STRIDES == ffi::PyBUF_STRIDES {
                &raw mut (*view).itemsize
            } else {
                core::ptr::null_mut()
            };
            (*view).suboffsets = core::ptr::null_mut();
            (*view).internal = core::ptr::null_mut();
        }
        Ok(())
    }

    /// # Safety
    /// Called by the interpreter for a view filled by `__getbuffer__`.
    #[allow(unsafe_code, reason = "buffer protocol")]
    unsafe fn __releasebuffer__(&self, _view: *mut ffi::Py_buffer) {
        let mut st = self.lock();
        st.exports = st.exports.saturating_sub(1);
        if st.exports == 0 && st.closed {
            st.secret = None;
        }
    }
}

/// Fetch a secret from the local vault-agent.
///
/// The socket is `$OPENVAULT_AGENT_SOCKET`, else the platform default.
/// Raises `Refused` (with `.code`), `BadName`, `AgentError`,
/// `ProtocolError` or `VaultError`; never returns an empty secret.
#[pyfunction]
fn fetch(py: Python<'_>, name: &str) -> PyResult<PySecret> {
    let secret = py
        .detach(|| vault_client::fetch(name))
        .map_err(|e| to_py(py, &e))?;
    Ok(PySecret {
        version: secret.version(),
        state: Mutex::new(State {
            secret: Some(secret),
            in_use: false,
            grant: false,
            close_pending: false,
            exports: 0,
            closed: false,
        }),
        pid: std::process::id(),
    })
}

/// `await fetch_async(name)`: `fetch` run in the event loop's default
/// executor (spec rule 7: the core stays synchronous).
#[pyfunction]
fn fetch_async<'py>(py: Python<'py>, name: &str) -> PyResult<Bound<'py, PyAny>> {
    let lp = py.import("asyncio")?.call_method0("get_running_loop")?;
    let f = wrap_pyfunction!(fetch, py)?;
    lp.call_method1("run_in_executor", (py.None(), f, name))
}

/// Make this process harder to read secrets from: no core dumps, and (on
/// Linux) not dumpable, so other processes of the same user can't attach
/// to it or read its memory through /proc.
#[cfg(unix)]
#[pyfunction]
#[allow(unsafe_code, reason = "two libc calls")]
fn harden_process() -> PyResult<()> {
    let zero = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: setrlimit with a valid, initialised struct.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const zero) } != 0 {
        return Err(PyOSError::new_err(
            std::io::Error::last_os_error().to_string(),
        ));
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: PR_SET_DUMPABLE takes one integer argument.
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
            return Err(PyOSError::new_err(
                std::io::Error::last_os_error().to_string(),
            ));
        }
    }
    Ok(())
}

/// Windows has no per-process core-dump switch to turn off here, so this
/// raises rather than pretend; see docs/client-python.md.
#[cfg(not(unix))]
#[pyfunction]
fn harden_process() -> PyResult<()> {
    Err(pyo3::exceptions::PyNotImplementedError::new_err(
        "harden_process: not available on Windows (no core-dump limit to set)",
    ))
}

/// Fetch secrets from the local vault-agent into locked memory.
#[pymodule]
fn vaultclient(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    m.add_class::<PySecret>()?;
    m.add_function(wrap_pyfunction!(fetch, m)?)?;
    m.add_function(wrap_pyfunction!(fetch_async, m)?)?;
    m.add_function(wrap_pyfunction!(harden_process, m)?)?;
    m.add("VaultError", py.get_type::<VaultError>())?;
    m.add("Refused", py.get_type::<Refused>())?;
    m.add("BadName", py.get_type::<BadName>())?;
    m.add("AgentError", py.get_type::<AgentError>())?;
    m.add("ProtocolError", py.get_type::<ProtocolError>())?;
    Ok(())
}
