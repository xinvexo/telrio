#[cfg(target_os = "macos")]
mod macos;

fn main() {
    #[cfg(target_os = "macos")]
    {
        macos::run();
    }
    #[cfg(not(target_os = "macos"))]
    {
        eprintln!("Telrio desktop UI currently targets macOS first (Windows & Linux backends follow over telrio-ui).");
        std::process::exit(1);
    }
}
