import React, { Fragment } from 'react';
import { Link, NavLink } from 'react-router-dom';

export const Breadcrumb: React.FC<{ items: { label: string; to?: string }[] }> = ({ items }) => (
  <nav className="breadcrumb" aria-label="Đường dẫn phân cấp">
    {items.map((item, index) => (
      <Fragment key={`${index}-${item.label}`}>
        {index > 0 && <span aria-hidden="true">›</span>}
        {item.to ? <Link to={item.to}>{item.label}</Link> : <span aria-current="page">{item.label}</span>}
      </Fragment>
    ))}
  </nav>
);

export const TabNav: React.FC<{ label: string; tabs: { to: string; label: string }[] }> = ({ label, tabs }) => (
  <nav className="tab-nav" aria-label={label}>
    {tabs.map((tab) => (
      <NavLink key={tab.to} to={tab.to} className={({ isActive }) => `tab-item ${isActive ? 'active' : ''}`}>
        {tab.label}
      </NavLink>
    ))}
  </nav>
);
