from django.contrib import admin
from .models import Alert, NetworkEvent

@admin.register(Alert)
class AlertAdmin(admin.ModelAdmin):
    list_display = ('timestamp', 'level', 'message', 'is_resolved')
    list_filter = ('level', 'is_resolved')
    search_fields = ('message',)
    ordering = ('-timestamp',)

@admin.register(NetworkEvent)
class NetworkEventAdmin(admin.ModelAdmin):
    list_display = ('timestamp', 'src_ip', 'dst_ip', 'protocol', 'length', 'is_anomaly')
    list_filter = ('protocol', 'is_anomaly')
    search_fields = ('src_ip', 'dst_ip')
    ordering = ('-timestamp',)