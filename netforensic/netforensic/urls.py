from django.contrib import admin
from django.urls import path
from django.contrib.auth import views as auth_views
from dashboard import views

urlpatterns = [
    # Authentication
    path('admin/', admin.site.urls),
    path('', views.index, name='index'),
    path('register/', views.register, name='register'),
    path('login/', auth_views.LoginView.as_view(template_name='dashboard/login.html'), name='login'),
    path('logout/', auth_views.LogoutView.as_view(next_page='/login/'), name='logout'),
    
    # Core Features
    path('upload-pcap/', views.upload_pcap, name='upload_pcap'),
    path('start-capture/', views.start_capture, name='start_capture'),
    path('resolve-alert/<int:alert_id>/', views.resolve_alert, name='resolve_alert'),
    path('report/', views.report, name='report'),
    
    # AI & ML
    path('ai-assistant/', views.ai_assistant, name='ai_assistant'),
    path('llm-query/', views.llm_query, name='llm_query'),
    path('generate-insight/', views.generate_insight, name='generate_insight'),
    path('ml-models/', views.ml_models, name='ml_models'),
    path('threat-intel/', views.threat_intel, name='threat_intel'),
    path('evaluation/', views.evaluation, name='evaluation'),
    
    # Investigation
    path('live-traffic/', views.live_traffic, name='live_traffic'),
    path('alerts/', views.alerts_page, name='alerts_page'),
    path('attack-timeline/', views.attack_timeline, name='attack_timeline'),
    path('ip-explorer/', views.ip_explorer, name='ip_explorer'),
    path('packet-search/', views.packet_search, name='packet_search'),
    
    # Network Map
    path('network-map/', views.network_map, name='network_map'),
    path('graph-data/', views.graph_data, name='graph_data'),
    
    # API Endpoints
    path('dashboard-stats/', views.dashboard_stats, name='dashboard_stats'),
    path('api/alerts/', views.api_alerts, name='api_alerts'),
    path('api/timeline/', views.api_timeline, name='api_timeline'),
    path('api/ip-details/<str:ip>/', views.api_ip_details, name='api_ip_details'),
    path('api/ip-details/search/', views.api_ip_search, name='api_ip_search'),
    
]