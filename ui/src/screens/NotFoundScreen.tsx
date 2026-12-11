import React from 'react';
import { Link } from 'react-router-dom';

export const NotFoundScreen: React.FC = () => (
  <div className="state-box">
    <h1 className="state-title">Không tìm thấy trang</h1>
    <div className="state-desc">Đường dẫn này không tồn tại.</div>
    <Link to="/projects" className="btn btn-sm">Về danh sách dự án</Link>
  </div>
);
