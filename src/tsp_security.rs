use std::path::Path;

pub struct TSPSecurityEngine {
    pub session_otp: String,
    pub is_sandbox_active: bool,
    pub allowed_app_title: String,
}

impl TSPSecurityEngine {
    pub fn new(otp: &str, target_app: &str) -> Self {
        Self {
            session_otp: otp.to_string(),
            is_sandbox_active: true,
            allowed_app_title: target_app.to_string(),
        }
    }

    pub fn validate_incoming_file(&self, file_path: &str, entered_otp: &str) -> Result<bool, &'static str> {
        if self.session_otp != entered_otp {
            return Err("TỪ CHỐI: Sai mã OTP xác thực tiếp nhận file!");
        }

        let path = Path::new(file_path);
        if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            let ext_lower = ext.to_lowercase();
            let allowed_list = ["xml", "xlsx", "xls", "pdf", "docx", "doc", "txt"];
            if allowed_list.contains(&ext_lower.as_str()) {
                return Ok(true);
            }
        }

        Err("CẢNH BÁO: Định dạng file không hợp lệ! Đã chặn file rủi ro.")
    }

    pub fn check_mouse_permission(&self, current_window_name: &str) -> bool {
        if !self.is_sandbox_active {
            return true;
        }
        current_window_name.contains(&self.allowed_app_title)
    }
}
