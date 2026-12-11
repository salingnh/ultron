import React from 'react';

/** Plain explanation of an M05 `TARGET_EXCLUDED` denial. */
export const TargetExcludedNote: React.FC<{ rule?: string }> = ({ rule }) =>
  rule === 'TARGET_EXCLUDED' ? (
    <div style={{ flexBasis: '100%', fontWeight: 600 }}>
      Bị chặn bởi loại trừ phạm vi của RoE: mục tiêu khớp một quy tắc loại trừ, hoặc công cụ này
      không thực thi được loại trừ đường dẫn URL.
    </div>
  ) : null;
