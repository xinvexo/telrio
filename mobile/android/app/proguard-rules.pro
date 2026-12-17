# Keep JNI entrypoints and wakeup callback invoked from Rust (`crates/telrio-ffi/src/android.rs`)
-keep class com.xinvexo.telrio.NativeClient {
    public void wake();
    private native <methods>;
}
